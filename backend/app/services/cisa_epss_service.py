import datetime
from typing import Any, Dict

from sqlalchemy.orm import Session

from app.core.time_utils import utc_iso, utc_now_naive


class CisaEpssService:
    """
    Exposure Management Service integrating CISA KEV (Known Exploited Vulnerabilities)
    and FIRST EPSS (Exploit Prediction Scoring System).
    """

    @staticmethod
    def calculate_risk_priority(cvss: float, epss: float, in_cisa_kev: bool) -> Dict[str, Any]:
        """
        Prioritizes exposure based on active exploitation probability.
        """
        cvss_safe = max(0.0, min(10.0, float(cvss or 0.0)))
        epss_safe = max(0.0, min(1.0, float(epss or 0.0)))
        # Composite risk score formula (EPSS heavily weighted for active weaponization)
        composite_score = (cvss_safe * 0.3) + (epss_safe * 10.0 * 0.4) + (3.0 if in_cisa_kev else 0.0)
        composite_score = min(10.0, round(composite_score, 2))

        if in_cisa_kev or epss_safe >= 0.85:
            sla_days = 2 # Immediate emergency remediation
            tier = "CRITICAL_EXPLOITED_ACTIVE"
        elif epss_safe >= 0.5 or cvss_safe >= 9.0:
            sla_days = 7
            tier = "HIGH_PROBABLE_EXPLOIT"
        else:
            sla_days = 30
            tier = "STANDARD_REMEDIATION"

        sla_deadline = utc_now_naive() + datetime.timedelta(days=sla_days)

        return {
            "composite_score": composite_score,
            "tier": tier,
            "sla_days": sla_days,
            "sla_deadline": sla_deadline
        }

    @staticmethod
    def sync_external_feeds_simulation() -> Dict[str, Any]:
        """Legacy helper returning metadata when no DB session is supplied."""
        return {
            "cisa_kev_version": "2027.02-local",
            "total_cisa_kev_tracked": 0,
            "epss_model_version": "v3.1-local",
            "sync_status": "Recalculated",
            "feed_mode": "local_kev_epss_recalculation",
            "last_synced_at": utc_iso(),
        }

    @staticmethod
    def recalculate_and_sync_kev_epss(db: Session) -> Dict[str, Any]:
        """Recalculate real composite risk scores, tiers, and SLAs across all ExposureVulnerability rows."""
        from app.models.offensive import ExposureVulnerability

        vulns = db.query(ExposureVulnerability).all()
        updated = 0
        kev_count = 0
        critical_count = 0
        high_count = 0
        for v in vulns:
            prio = CisaEpssService.calculate_risk_priority(
                v.cvss_score or 0.0,
                v.epss_score or 0.0,
                bool(v.is_in_cisa_kev),
            )
            if v.remediation_sla_deadline is None or abs((v.remediation_sla_deadline - prio["sla_deadline"]).total_seconds()) > 60:
                v.remediation_sla_deadline = prio["sla_deadline"]
                updated += 1
            if v.is_in_cisa_kev:
                kev_count += 1
            if prio["tier"] == "CRITICAL_EXPLOITED_ACTIVE":
                critical_count += 1
            elif prio["tier"] == "HIGH_PROBABLE_EXPLOIT":
                high_count += 1
        db.commit()
        return {
            "cisa_kev_version": "2027.02-local",
            "total_cisa_kev_tracked": kev_count,
            "total_vulnerabilities_evaluated": len(vulns),
            "vulnerabilities_updated": updated,
            "critical_active_count": critical_count,
            "high_probable_count": high_count,
            "epss_model_version": "v3.1-local",
            "feed_mode": "local_kev_epss_recalculation",
            "sync_status": "Success",
            "last_synced_at": utc_iso(),
        }
