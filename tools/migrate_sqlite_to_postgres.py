"""
VIGILO — Safe SQLite to Neon PostgreSQL One-Time Migration Utility

Defaults to DRY-RUN mode (reads source, inspects destination, inserts nothing).
Actual migration requires passing `--execute`.

Usage:
  Dry-run:
    python tools/migrate_sqlite_to_postgres.py
  Execute:
    python tools/migrate_sqlite_to_postgres.py --execute

Environment:
  DATABASE_URL  Target Neon PostgreSQL connection string (never printed).
"""

import argparse
import os
import sqlite3
import sys
from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import Boolean, create_engine, func, inspect, select
from sqlalchemy.engine import Engine

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
DEFAULT_SQLITE_PATH = os.path.join(BACKEND_DIR, "database", "threats.db")

if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from database.db import normalize_database_url  # noqa: E402
from database.models import Base  # noqa: E402

EXPECTED_SOURCE_COUNTS: Dict[str, int] = {
    "campaigns": 16,
    "threat_records": 61,
    "threat_evidence": 61,
    "threat_iocs": 61,
    "threat_score_breakdowns": 61,
    "threat_tags": 212,
    "threat_timelines": 244,
}


def get_parent_first_table_order(metadata) -> List[str]:
    """
    Computes a deterministic parent-first topological ordering from SQLAlchemy
    foreign-key metadata. Raises RuntimeError if circular FK dependencies exist.
    """
    tables = metadata.tables
    deps: Dict[str, Set[str]] = {name: set() for name in tables}
    dependents: Dict[str, Set[str]] = {name: set() for name in tables}

    for name, tbl in tables.items():
        for fk in tbl.foreign_keys:
            parent_name = fk.column.table.name
            if parent_name == name:
                continue  # ignore self-reference if ever added
            if parent_name in tables and parent_name not in deps[name]:
                deps[name].add(parent_name)
                dependents[parent_name].add(name)

    in_degree = {name: len(parents) for name, parents in deps.items()}
    ready = deque(sorted(name for name, deg in in_degree.items() if deg == 0))
    order: List[str] = []

    while ready:
        current = ready.popleft()
        order.append(current)
        for child in sorted(dependents[current]):
            in_degree[child] -= 1
            if in_degree[child] == 0:
                ready.append(child)

    if len(order) != len(tables):
        unresolved = sorted(set(tables.keys()) - set(order))
        raise RuntimeError(f"Circular foreign-key dependency detected among tables: {unresolved}")

    return order


def convert_row_types(row_dict: Dict[str, Any], bool_columns: Set[str]) -> Dict[str, Any]:
    """
    Converts SQLite 0/1 integer values to Python bool ONLY for SQLAlchemy Boolean
    columns. Preserves NULL (None), UUID strings, timestamps, and JSON text exactly.
    """
    converted: Dict[str, Any] = {}
    for key, val in row_dict.items():
        if key in bool_columns and val is not None:
            converted[key] = bool(val)
        else:
            converted[key] = val
    return converted


def open_sqlite_readonly(sqlite_path: str) -> sqlite3.Connection:
    if not os.path.isfile(sqlite_path):
        raise FileNotFoundError(f"Source SQLite database not found: {sqlite_path}")
    uri_path = os.path.abspath(sqlite_path).replace(os.sep, "/")
    conn = sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def verify_source_integrity_and_counts(src_conn: sqlite3.Connection, table_order: List[str], strict_counts: bool) -> Dict[str, int]:
    cur = src_conn.cursor()
    integrity = [row[0] for row in cur.execute("PRAGMA integrity_check;").fetchall()]
    if integrity != ["ok"]:
        raise RuntimeError(f"Source SQLite integrity check failed: {integrity}")

    counts: Dict[str, int] = {}
    for name in table_order:
        count = cur.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
        counts[name] = count
        if strict_counts and name in EXPECTED_SOURCE_COUNTS:
            expected = EXPECTED_SOURCE_COUNTS[name]
            if count != expected:
                raise RuntimeError(
                    f"Source count mismatch for '{name}': found {count}, expected {expected}"
                )
    return counts


def read_table_rows(src_conn: sqlite3.Connection, table_name: str, col_names: List[str], bool_cols: Set[str]) -> List[Dict[str, Any]]:
    quoted_cols = ", ".join(f'"{c}"' for c in col_names)
    rows = src_conn.execute(f'SELECT {quoted_cols} FROM "{table_name}"').fetchall()
    return [convert_row_types(dict(r), bool_cols) for r in rows]


def verify_destination_empty(engine: Engine, table_order: List[str]) -> Dict[str, Optional[int]]:
    """
    Checks existing destination tables BEFORE creating schema or inserting rows.
    Returns table -> row count (None if table does not yet exist).
    """
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    dest_counts: Dict[str, Optional[int]] = {}

    with engine.connect() as conn:
        for name in table_order:
            if name not in existing_tables:
                dest_counts[name] = None
            else:
                tbl = Base.metadata.tables[name]
                dest_counts[name] = conn.execute(select(func.count()).select_from(tbl)).scalar_one()

    populated = {k: v for k, v in dest_counts.items() if v is not None and v > 0}
    if populated:
        raise RuntimeError(
            f"ABORT: Destination database already contains records: {populated}. "
            "Migration will not overwrite or duplicate existing data."
        )
    return dest_counts


def verify_fk_integrity_in_tx(conn, metadata) -> List[Tuple[str, str, int]]:
    """
    Verifies zero orphan foreign-key references inside the active transaction
    prior to committing.
    """
    failures: List[Tuple[str, str, int]] = []
    for name, tbl in metadata.tables.items():
        for fk in tbl.foreign_keys:
            child_col = fk.parent
            parent_tbl = fk.column.table
            parent_col = fk.column
            orphan_query = (
                select(func.count())
                .select_from(tbl)
                .where(child_col.is_not(None))
                .where(child_col.notin_(select(parent_col).select_from(parent_tbl)))
            )
            orphan_count = conn.execute(orphan_query).scalar_one()
            if orphan_count > 0:
                failures.append((f"{name}.{child_col.name}", f"{parent_tbl.name}.{parent_col.name}", orphan_count))
    return failures


def run_migration(
    sqlite_path: str,
    target_database_url: str,
    execute: bool = False,
    strict_counts: bool = True,
    allow_non_postgres_for_test: bool = False,
) -> Dict[str, Any]:
    normalized_url = normalize_database_url(target_database_url)
    if not normalized_url:
        raise ValueError("DATABASE_URL is empty or unset.")
    if not allow_non_postgres_for_test and not normalized_url.startswith("postgresql"):
        raise ValueError("DATABASE_URL must point to PostgreSQL for Neon migration.")

    table_order = get_parent_first_table_order(Base.metadata)
    src_conn: Optional[sqlite3.Connection] = None
    engine: Optional[Engine] = None

    try:
        # 1. Open source SQLite in strict read-only mode
        src_conn = open_sqlite_readonly(sqlite_path)
        src_counts = verify_source_integrity_and_counts(src_conn, table_order, strict_counts=strict_counts)

        # 2. Connect to target DB (never print credentials or URL)
        engine_kwargs = {"pool_pre_ping": True} if normalized_url.startswith("postgresql") else {}
        engine = create_engine(normalized_url, **engine_kwargs)

        # 3. Inspect destination state BEFORE creating schema
        dest_counts = verify_destination_empty(engine, table_order)

        if not execute:
            print("[DRY-RUN] Destination is empty and eligible for migration.")
            print("[DRY-RUN] Parent-first table order:")
            for name in table_order:
                state = "missing (would create)" if dest_counts[name] is None else "exists (0 rows)"
                print(f"  - {name}: source={src_counts[name]} rows | destination={state}")
            print("[DRY-RUN] No schema created and no rows inserted. Pass --execute to migrate.")
            return {"mode": "dry-run", "table_order": table_order, "source_counts": src_counts, "dest_counts": dest_counts}

        # 4. Create schema (idempotent; never drops or truncates)
        Base.metadata.create_all(bind=engine)

        # 5. Load all source rows in memory (small dataset ~600 KB) before atomic insert
        staged_rows: Dict[str, List[Dict[str, Any]]] = {}
        for name in table_order:
            tbl = Base.metadata.tables[name]
            col_names = [c.name for c in tbl.columns]
            bool_cols = {c.name for c in tbl.columns if isinstance(c.type, Boolean)}
            staged_rows[name] = read_table_rows(src_conn, name, col_names, bool_cols)

        # 6. Insert all tables atomically in ONE transaction; rollback on any error
        inserted_counts: Dict[str, int] = {}
        with engine.begin() as tx:
            for name in table_order:
                tbl = Base.metadata.tables[name]
                rows = staged_rows[name]
                if rows:
                    tx.execute(tbl.insert(), rows)

            # Verify exact row counts inside the transaction before commit
            for name in table_order:
                tbl = Base.metadata.tables[name]
                dst_cnt = tx.execute(select(func.count()).select_from(tbl)).scalar_one()
                if dst_cnt != src_counts[name]:
                    raise RuntimeError(
                        f"Row count mismatch on '{name}' before commit: source={src_counts[name]}, destination={dst_cnt}"
                    )
                inserted_counts[name] = dst_cnt

            # Verify foreign-key integrity inside the transaction before commit
            fk_failures = verify_fk_integrity_in_tx(tx, Base.metadata)
            if fk_failures:
                raise RuntimeError(f"Foreign-key integrity verification failed: {fk_failures}")

        print("[MIGRATION COMPLETE] All 7 tables migrated atomically and verified:")
        for name in table_order:
            print(f"  - {name}: {inserted_counts[name]} rows")
        return {"mode": "execute", "table_order": table_order, "source_counts": src_counts, "inserted_counts": inserted_counts}
    finally:
        if src_conn is not None:
            src_conn.close()
        if engine is not None:
            engine.dispose()


def main():
    parser = argparse.ArgumentParser(description="Safe VIGILO SQLite -> Neon PostgreSQL migration utility")
    parser.add_argument("--sqlite-path", default=DEFAULT_SQLITE_PATH, help="Path to source SQLite threats.db")
    parser.add_argument("--execute", action="store_true", help="Perform the actual migration (omit for dry-run)")
    parser.add_argument("--no-strict-counts", action="store_true", help="Skip hardcoded expected row counts check")
    args = parser.parse_args()

    target_url = os.getenv("DATABASE_URL", "").strip()
    if not target_url:
        print("ERROR: DATABASE_URL environment variable is not set.", file=sys.stderr)
        sys.exit(1)

    try:
        run_migration(
            sqlite_path=args.sqlite_path,
            target_database_url=target_url,
            execute=args.execute,
            strict_counts=not args.no_strict_counts,
        )
    except Exception as exc:
        print(f"MIGRATION FAILED: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
