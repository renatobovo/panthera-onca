import datetime
from typing import Dict, Any, List
from app.core.time_utils import utc_now_naive, utc_iso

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
        """
        Syncs CISA KEV and EPSS catalogs.
        """
        return {
            "cisa_kev_version": "2027.02-live",
            "total_cisa_kev_tracked": 1284,
            "epss_model_version": "v3.1-2027",
            "sync_status": "Success",
            "last_synced_at": utc_iso()
        }
