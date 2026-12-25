import logging
import urllib.parse
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session
from models.response import AnalyzeResponse
from database.db import SessionLocal
from repositories.threat_repository import ThreatRepository
from services.campaign_service import CampaignService
from services.enrichment_pipeline import EnrichmentPipeline

logger = logging.getLogger("vigilo.persistence")

class ThreatIntelligenceService:
    @staticmethod
    def process_and_store_threat(
        analysis: AnalyzeResponse,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Asynchronously called background task. Stores intelligence & executes enrichment pipeline.
        Preserves threat-only persistence policy (ignores Safe or threat_score < 51).
        Idempotent on analysis_id to prevent duplicate records or double-counted campaigns.
        Accepts an optional injected SQLAlchemy Session (e.g. bound to a savepoint-backed
        verification transaction); when omitted, manages its own SessionLocal() lifecycle.
        """
        if analysis.status == "Safe" or analysis.threat_score < 51:
            return {"status": "skipped", "analysis_id": analysis.analysis_id}

        owns_session = db is None
        session = SessionLocal() if owns_session else db
        domain = ""
        try:
            # Extract domain safely
            try:
                parsed = urllib.parse.urlparse(
                    analysis.url if "://" in analysis.url else "https://" + analysis.url
                )
                domain = (parsed.hostname or analysis.url).lower()
            except Exception:
                domain = analysis.url.lower()

            # Idempotency check: prevent duplicate threat records & campaign double-counting
            existing = ThreatRepository.get_threat_by_analysis_id(session, analysis.analysis_id)
            if existing is not None:
                logger.info(
                    "Duplicate threat persistence skipped (analysis_id=%s, existing_id=%s)",
                    analysis.analysis_id,
                    existing.id,
                )
                return {
                    "status": "duplicate",
                    "analysis_id": analysis.analysis_id,
                    "threat_id": existing.id,
                    "campaign_id": existing.campaign_id,
                }

            # Process Campaign Association
            campaign, is_new = CampaignService.process_campaign_association(
                db=session,
                website_identity=analysis.website_identity,
                attack_type=analysis.attack_type,
                url=analysis.url,
                threat_score=analysis.threat_score
            )

            # Create Base Threat Record with Full Single Source Analysis
            threat = ThreatRepository.create_threat_record(
                db=session,
                campaign_id=campaign.id,
                analysis=analysis,
                domain=domain,
                browser="Chrome"
            )

            # Execute Enrichment Pipeline
            enrichment_result = EnrichmentPipeline.execute_pipeline(
                db=session,
                threat=threat,
                campaign=campaign,
                analysis_reason=analysis.reason,
                information_at_risk=analysis.information_at_risk,
                why_blocked=analysis.why_blocked,
                is_new_campaign=is_new
            )

            if enrichment_result.get("status") != "COMPLETE":
                logger.error(
                    "Threat enrichment failed (analysis_id=%s, threat_id=%s, domain=%s, error=%s)",
                    analysis.analysis_id,
                    threat.id,
                    domain,
                    enrichment_result.get("error", "unknown"),
                )
                return {
                    "status": "enrichment_failed",
                    "analysis_id": analysis.analysis_id,
                    "threat_id": threat.id,
                    "campaign_id": campaign.id,
                    "error": enrichment_result.get("error", "unknown"),
                }

            logger.info(
                "Threat intelligence saved (analysis_id=%s, threat_id=%s, campaign_id=%s, domain=%s)",
                analysis.analysis_id,
                threat.id,
                campaign.id,
                domain,
            )
            return {
                "status": "saved",
                "analysis_id": analysis.analysis_id,
                "threat_id": threat.id,
                "campaign_id": campaign.id,
            }

        except Exception as e:
            try:
                session.rollback()
            except Exception:
                logger.exception("Rollback failed during threat persistence error handling")
            logger.exception(
                "Error saving threat intelligence (analysis_id=%s, domain=%s)",
                getattr(analysis, "analysis_id", "unknown"),
                domain,
            )
            return {
                "status": "failed",
                "analysis_id": getattr(analysis, "analysis_id", "unknown"),
                "error": str(e),
            }
        finally:
            if owns_session:
                session.close()
