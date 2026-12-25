"""
VIGILO — Safe One-Time Neon PostgreSQL Persistence Verification Tool

Verifies the REAL ThreatIntelligenceService persistence + EnrichmentPipeline
workflow inside a single outer database transaction with savepoint isolation,
then unconditionally rolls back so ZERO test rows remain in production.

Safety guarantees:
  - Uses an RFC 2606 synthetic `.invalid` domain and in-memory AnalyzeResponse.
  - Never calls the URL analyzer or makes any external network request.
  - Never prints DATABASE_URL or credentials.
  - Fails safely if outer transaction isolation cannot be established.
  - Rolls back the outer transaction in a guaranteed `finally` block.
  - Verifies post-rollback counts across all 7 tables match the original baseline.

Usage (PowerShell):
  $env:DATABASE_URL="postgresql://<your-neon-url>?sslmode=require"
  python tools/verify_neon_persistence.py
"""

import os
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import create_engine, event, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from database.db import normalize_database_url  # noqa: E402
from database.models import (  # noqa: E402
    Base,
    Campaign,
    ThreatEvidence,
    ThreatIOC,
    ThreatRecord,
    ThreatScoreBreakdown,
    ThreatTag,
    ThreatTimeline,
)
from models.response import AnalyzeResponse  # noqa: E402
from services.threat_intelligence_service import ThreatIntelligenceService  # noqa: E402

TABLE_MODELS = [
    ("campaigns", Campaign),
    ("threat_records", ThreatRecord),
    ("threat_evidence", ThreatEvidence),
    ("threat_iocs", ThreatIOC),
    ("threat_score_breakdowns", ThreatScoreBreakdown),
    ("threat_tags", ThreatTag),
    ("threat_timelines", ThreatTimeline),
]


def build_synthetic_analysis(tag: Optional[str] = None) -> AnalyzeResponse:
    """Builds a completely synthetic in-memory AnalyzeResponse using RFC 2606 .invalid domain."""
    suffix = tag or uuid.uuid4().hex[:10]
    analysis_id = f"anl_verify_neon_{suffix}"
    synthetic_domain = f"vigilo-synth-{suffix}.invalid"
    synthetic_url = f"https://{synthetic_domain}/verify"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return AnalyzeResponse(
        analysis_id=analysis_id,
        timestamp=now_iso,
        url=synthetic_url,
        status="High Risk",
        threat_score=88,
        confidence=95,
        confidence_level="High",
        website_identity=f"VigiloSynth{suffix}",
        attack_type="Synthetic Verification Test",
        category="Brand Deception",
        sub_category="Synthetic Verification",
        reason="Synthetic in-memory verification payload (will be rolled back).",
        risk_reasoning_summary="Synthetic persistence verification test record.",
        information_at_risk=["Synthetic Test Field"],
        why_blocked=["Synthetic verification rule trigger"],
        recommended_action="Synthetic test — no action required.",
        score_breakdown=[{"factor": "Synthetic Check", "weight": 88, "evidence": "In-memory test"}],
        structured_evidence={"matched_rules": [], "execution_time_ms": 1.0},
        ioc={"registered_domain": synthetic_domain, "fingerprint": f"synth-{suffix}"},
        threat_fingerprint=f"synth-{suffix}",
        connection_security="HTTPS Configured",
        transport_protocol="HTTPS",
        tls_status="Unverified",
        security_reason="Synthetic test record — no network request performed.",
        overall_status="High Risk",
        threat_status="High Risk",
        engine_version="4.3.2",
        feature_schema="4.3.2",
        brand_db_version="2026.08",
    )


def get_table_counts(engine: Engine) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    with engine.connect() as conn:
        for name, model in TABLE_MODELS:
            counts[name] = conn.execute(select(func.count()).select_from(model)).scalar_one()
    return counts


def verify_persistence(
    database_url: str,
    allow_non_postgres_for_test: bool = False,
) -> Dict[str, Any]:
    normalized_url = normalize_database_url(database_url)
    if not normalized_url:
        raise ValueError("DATABASE_URL is empty or unset.")
    if not allow_non_postgres_for_test and not normalized_url.startswith("postgresql"):
        raise ValueError("Refusing to run: DATABASE_URL must point to PostgreSQL.")

    engine_kwargs: Dict[str, Any] = {"pool_pre_ping": True} if normalized_url.startswith("postgresql") else {}
    engine = create_engine(normalized_url, **engine_kwargs)

    # pysqlite quirk: disable implicit BEGIN so SAVEPOINTs stay strictly inside outer_tx
    if normalized_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _do_connect(dbapi_connection, _connection_record):
            dbapi_connection.isolation_level = None

        @event.listens_for(engine, "begin")
        def _do_begin(connection):
            connection.exec_driver_sql("BEGIN")

    baseline_counts: Dict[str, int] = {}
    post_rollback_counts: Dict[str, int] = {}
    synthetic = build_synthetic_analysis()
    verification: Dict[str, Any] = {
        "analysis_id": synthetic.analysis_id,
        "rollback_verified": False,
        "counts_unchanged": False,
    }

    conn = None
    outer_tx = None
    session: Optional[Session] = None

    try:
        # 1. Capture baseline row counts across all 7 tables
        baseline_counts = get_table_counts(engine)
        verification["baseline_counts"] = baseline_counts

        # 2. Open dedicated connection and outer transaction (fail safely if unavailable)
        conn = engine.connect()
        outer_tx = conn.begin()
        if not conn.in_transaction() or not outer_tx.is_active:
            raise RuntimeError("Outer transaction isolation could not be established; aborting safely.")

        # 3. Bind session using savepoint mode so internal commits stay inside outer_tx
        session = Session(bind=conn, join_transaction_mode="create_savepoint")

        # 4. Exercise real persistence + enrichment workflow (1st call)
        first_res = ThreatIntelligenceService.process_and_store_threat(synthetic, db=session)
        if first_res.get("status") != "saved":
            raise RuntimeError(f"Expected status='saved', got: {first_res}")

        threat_id = first_res["threat_id"]
        campaign_id = first_res["campaign_id"]

        # 5. Verify all 7 tables + enrichment status inside the outer transaction
        threat = session.query(ThreatRecord).filter_by(id=threat_id).first()
        if threat is None:
            raise RuntimeError("ThreatRecord not visible inside outer transaction.")
        if threat.analysis_id != synthetic.analysis_id:
            raise RuntimeError("Stored analysis_id does not match synthetic AnalyzeResponse.")
        if threat.campaign_id != campaign_id:
            raise RuntimeError("Stored campaign_id mismatch.")
        if threat.processing_status != "COMPLETE" or not threat.investigation_ready:
            raise RuntimeError(
                f"Enrichment incomplete: status={threat.processing_status}, ready={threat.investigation_ready}"
            )

        campaign = session.query(Campaign).filter_by(id=campaign_id).first()
        if campaign is None:
            raise RuntimeError("Campaign not visible inside outer transaction.")
        initial_occurrences = campaign.occurrences

        in_tx_counts = {
            "campaigns": 1 if campaign is not None else 0,
            "threat_records": session.query(ThreatRecord).filter_by(analysis_id=synthetic.analysis_id).count(),
            "threat_evidence": session.query(ThreatEvidence).filter_by(threat_id=threat_id).count(),
            "threat_iocs": session.query(ThreatIOC).filter_by(threat_id=threat_id).count(),
            "threat_score_breakdowns": session.query(ThreatScoreBreakdown).filter_by(threat_id=threat_id).count(),
            "threat_tags": session.query(ThreatTag).filter_by(threat_id=threat_id).count(),
            "threat_timelines": session.query(ThreatTimeline).filter_by(threat_id=threat_id).count(),
        }

        for k in ("campaigns", "threat_records", "threat_evidence", "threat_iocs", "threat_score_breakdowns"):
            if in_tx_counts[k] != 1:
                raise RuntimeError(f"Expected 1 row in {k} for synthetic test, found {in_tx_counts[k]}")
        for k in ("threat_tags", "threat_timelines"):
            if in_tx_counts[k] < 1:
                raise RuntimeError(f"Expected >=1 row in {k} for synthetic test, found {in_tx_counts[k]}")

        # 6. Verify idempotent duplicate handling inside the same outer transaction
        second_res = ThreatIntelligenceService.process_and_store_threat(synthetic, db=session)
        if second_res.get("status") != "duplicate":
            raise RuntimeError(f"Expected duplicate protection status='duplicate', got: {second_res}")
        if second_res.get("threat_id") != threat_id:
            raise RuntimeError("Duplicate call did not return original threat_id.")

        dup_count = session.query(ThreatRecord).filter_by(analysis_id=synthetic.analysis_id).count()
        if dup_count != 1:
            raise RuntimeError(f"Duplicate call created extra ThreatRecord rows: {dup_count}")

        session.refresh(campaign)
        if campaign.occurrences != initial_occurrences:
            raise RuntimeError(
                f"Duplicate call incremented campaign.occurrences: {initial_occurrences} -> {campaign.occurrences}"
            )

        verification["in_tx_counts"] = in_tx_counts
        verification["first_result"] = first_res["status"]
        verification["duplicate_result"] = second_res["status"]
        verification["enrichment_status"] = threat.processing_status

    finally:
        if session is not None:
            session.close()
        if outer_tx is not None and outer_tx.is_active:
            outer_tx.rollback()
            verification["rollback_verified"] = True
        if conn is not None:
            conn.close()

    # 7. Verify in a brand-new connection that zero synthetic rows persisted
    try:
        post_rollback_counts = get_table_counts(engine)
        verification["post_rollback_counts"] = post_rollback_counts
        verification["counts_unchanged"] = post_rollback_counts == baseline_counts
        if not verification["counts_unchanged"]:
            raise RuntimeError(
                f"CRITICAL: Table counts changed after rollback! baseline={baseline_counts}, after={post_rollback_counts}"
            )
    finally:
        engine.dispose()

    return verification


def main() -> None:
    target_url = os.getenv("DATABASE_URL", "").strip()
    if not target_url:
        print("ERROR: DATABASE_URL environment variable is not set.", file=sys.stderr)
        sys.exit(1)

    try:
        res = verify_persistence(target_url)
    except Exception as exc:
        print(f"VERIFICATION FAILED: {exc}", file=sys.stderr)
        sys.exit(1)

    print("[VERIFICATION PASS] Neon persistence verified inside rolled-back outer transaction.")
    print(f"  analysis_id:       {res['analysis_id']}")
    print(f"  first_result:      {res['first_result']}")
    print(f"  duplicate_result:  {res['duplicate_result']}")
    print(f"  enrichment_status: {res['enrichment_status']}")
    print(f"  in_tx_counts:      {res['in_tx_counts']}")
    print(f"  rollback_verified: {res['rollback_verified']}")
    print(f"  counts_unchanged:  {res['counts_unchanged']}")
    print("  baseline vs post-rollback counts:")
    for tbl in res["baseline_counts"]:
        print(f"    - {tbl}: {res['baseline_counts'][tbl]} -> {res['post_rollback_counts'][tbl]}")


if __name__ == "__main__":
    main()
