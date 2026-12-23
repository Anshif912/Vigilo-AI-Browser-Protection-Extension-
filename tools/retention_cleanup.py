"""
VIGILO — Safe Dry-Run-First Database Retention Cleanup Utility

Deletes expired threat records (and orphaned campaigns) in strict child-first
foreign-key order inside ONE atomic transaction.

Safety guarantees:
  - DRY-RUN by default; requires explicit `--execute` to delete rows.
  - Requires `--days >= 1` (prevents accidental 0-day full wipes).
  - Refuses to delete ALL threat records unless `--allow-delete-all` is passed.
  - Never prints DATABASE_URL or credentials.
  - Never runs automatically against production.
  - Preserves all recent records and active campaigns.

Usage (PowerShell):
  Dry-run (safe, deletes nothing):
    $env:DATABASE_URL="postgresql://<your-neon-url>?sslmode=require"
    python tools/retention_cleanup.py --days 90

  Execute (only after reviewing dry-run summary):
    python tools/retention_cleanup.py --days 90 --execute
"""

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.engine import Engine

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from database.db import normalize_database_url  # noqa: E402
from database.models import (  # noqa: E402
    Campaign,
    ThreatEvidence,
    ThreatIOC,
    ThreatRecord,
    ThreatScoreBreakdown,
    ThreatTag,
    ThreatTimeline,
)


def compute_cutoff_iso(retention_days: int, now_utc: datetime | None = None) -> str:
    if retention_days < 1:
        raise ValueError("retention_days must be >= 1 to prevent accidental full-table deletion.")
    base_time = now_utc or datetime.now(timezone.utc)
    cutoff = base_time - timedelta(days=retention_days)
    return cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")


def run_retention_cleanup(
    database_url: str,
    retention_days: int,
    execute: bool = False,
    allow_delete_all: bool = False,
    now_utc: datetime | None = None,
) -> Dict[str, Any]:
    cutoff_iso = compute_cutoff_iso(retention_days, now_utc=now_utc)
    normalized_url = normalize_database_url(database_url)
    if not normalized_url:
        raise ValueError("DATABASE_URL is empty or unset.")

    engine_kwargs: Dict[str, Any] = {"pool_pre_ping": True} if normalized_url.startswith("postgresql") else {}
    engine: Engine = create_engine(normalized_url, **engine_kwargs)

    try:
        with engine.begin() as tx:
            total_threats = tx.execute(select(func.count()).select_from(ThreatRecord)).scalar_one()
            expired_threat_ids: List[str] = list(
                tx.execute(
                    select(ThreatRecord.id).where(ThreatRecord.created_at < cutoff_iso)
                ).scalars().all()
            )

            if total_threats > 0 and len(expired_threat_ids) == total_threats and not allow_delete_all:
                raise RuntimeError(
                    f"SAFETY ABORT: Retention cutoff ({cutoff_iso}) would delete ALL {total_threats} "
                    "threat_records. Pass --allow-delete-all only if this is intentional."
                )

            # Determine campaigns that will have zero remaining threats after expired threat deletion
            remaining_campaign_ids = set(
                tx.execute(
                    select(ThreatRecord.campaign_id)
                    .where(ThreatRecord.campaign_id.is_not(None))
                    .where(ThreatRecord.created_at >= cutoff_iso)
                ).scalars().all()
            )
            expired_campaign_candidates = list(
                tx.execute(
                    select(Campaign.id)
                    .where(Campaign.last_seen < cutoff_iso)
                    .where(Campaign.created_at < cutoff_iso)
                ).scalars().all()
            )
            orphan_campaign_ids = [cid for cid in expired_campaign_candidates if cid not in remaining_campaign_ids]

            # Count records to be deleted in child-first FK order
            def _count_in(model, col, ids: List[str]) -> int:
                if not ids:
                    return 0
                return tx.execute(select(func.count()).select_from(model).where(col.in_(ids))).scalar_one()

            timeline_threat_ids_cnt = _count_in(ThreatTimeline, ThreatTimeline.threat_id, expired_threat_ids)
            timeline_camp_only_cnt = 0
            if orphan_campaign_ids:
                q = (
                    select(func.count())
                    .select_from(ThreatTimeline)
                    .where(ThreatTimeline.campaign_id.in_(orphan_campaign_ids))
                )
                if expired_threat_ids:
                    q = q.where(
                        (ThreatTimeline.threat_id.is_(None))
                        | (ThreatTimeline.threat_id.notin_(expired_threat_ids))
                    )
                timeline_camp_only_cnt = tx.execute(q).scalar_one()

            summary = {
                "threat_tags": _count_in(ThreatTag, ThreatTag.threat_id, expired_threat_ids),
                "threat_timelines": timeline_threat_ids_cnt + timeline_camp_only_cnt,
                "threat_evidence": _count_in(ThreatEvidence, ThreatEvidence.threat_id, expired_threat_ids),
                "threat_iocs": _count_in(ThreatIOC, ThreatIOC.threat_id, expired_threat_ids),
                "threat_score_breakdowns": _count_in(ThreatScoreBreakdown, ThreatScoreBreakdown.threat_id, expired_threat_ids),
                "threat_records": len(expired_threat_ids),
                "campaigns": len(orphan_campaign_ids),
            }

            if not execute:
                return {
                    "mode": "dry-run",
                    "cutoff_utc": cutoff_iso,
                    "retention_days": retention_days,
                    "total_threats_before": total_threats,
                    "would_delete": summary,
                }

            # Child-first FK-safe deletions inside single atomic transaction
            if expired_threat_ids:
                tx.execute(delete(ThreatTag).where(ThreatTag.threat_id.in_(expired_threat_ids)))
                tx.execute(delete(ThreatTimeline).where(ThreatTimeline.threat_id.in_(expired_threat_ids)))
                tx.execute(delete(ThreatEvidence).where(ThreatEvidence.threat_id.in_(expired_threat_ids)))
                tx.execute(delete(ThreatIOC).where(ThreatIOC.threat_id.in_(expired_threat_ids)))
                tx.execute(delete(ThreatScoreBreakdown).where(ThreatScoreBreakdown.threat_id.in_(expired_threat_ids)))
                tx.execute(delete(ThreatRecord).where(ThreatRecord.id.in_(expired_threat_ids)))

            if orphan_campaign_ids:
                # Re-verify inside the transaction AFTER expired threat deletion that
                # each candidate campaign has ZERO remaining threat_records.
                still_linked = set(
                    tx.execute(
                        select(ThreatRecord.campaign_id)
                        .where(ThreatRecord.campaign_id.in_(orphan_campaign_ids))
                    ).scalars().all()
                )
                verified_orphans = [cid for cid in orphan_campaign_ids if cid not in still_linked]
                if verified_orphans:
                    tx.execute(delete(ThreatTimeline).where(ThreatTimeline.campaign_id.in_(verified_orphans)))
                    tx.execute(delete(Campaign).where(Campaign.id.in_(verified_orphans)))
                summary["campaigns"] = len(verified_orphans)

            return {
                "mode": "execute",
                "cutoff_utc": cutoff_iso,
                "retention_days": retention_days,
                "total_threats_before": total_threats,
                "deleted": summary,
            }
    finally:
        engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="VIGILO dry-run-first retention cleanup utility")
    parser.add_argument("--days", type=int, required=True, help="Delete threat records older than N days (>=1)")
    parser.add_argument("--execute", action="store_true", help="Actually delete expired rows (omit for dry-run)")
    parser.add_argument("--allow-delete-all", action="store_true", help="Explicitly allow deleting all threat records")
    args = parser.parse_args()

    target_url = os.getenv("DATABASE_URL", "").strip()
    if not target_url:
        print("ERROR: DATABASE_URL environment variable is not set.", file=sys.stderr)
        sys.exit(1)

    try:
        res = run_retention_cleanup(
            database_url=target_url,
            retention_days=args.days,
            execute=args.execute,
            allow_delete_all=args.allow_delete_all,
        )
    except Exception as exc:
        print(f"RETENTION CLEANUP FAILED: {exc}", file=sys.stderr)
        sys.exit(1)

    label = "DRY-RUN" if res["mode"] == "dry-run" else "EXECUTED"
    counts = res.get("would_delete") if res["mode"] == "dry-run" else res.get("deleted")
    print(f"[RETENTION {label}] cutoff={res['cutoff_utc']} (days={res['retention_days']})")
    for tbl, cnt in counts.items():
        print(f"  - {tbl}: {cnt}")


if __name__ == "__main__":
    main()
