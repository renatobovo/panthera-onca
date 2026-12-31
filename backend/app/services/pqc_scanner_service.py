from typing import Dict, Any, List


class PQCScannerService:
    """
    Post-Quantum Cryptography (PQC) readiness & migration analyzer.
    Tracks compliance with NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA).
    """

    PQC_STANDARDS = {
        "Key Encapsulation": "ML-KEM (Kyber) - FIPS 203",
        "Digital Signature": "ML-DSA (Dilithium) - FIPS 204",
        "Stateless Hash Signature": "SLH-DSA (SPHINCS+) - FIPS 205"
    }

    @staticmethod
    def evaluate_crypto_posture(assets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Calculates organizational quantum risk and readiness level.
        """
        if not assets:
            return {
                "standards_referenced": PQCScannerService.PQC_STANDARDS,
                "total_cryptographic_assets": 0,
                "quantum_safe_assets_count": 0,
                "pqc_migration_readiness_pct": 0.0,
                "quantum_risk_tier": "UNKNOWN",
                "stage_breakdown": {},
                "target_deadline": "2027 Full Transition Baseline",
            }

        migrated_count = sum(
            1 for a in assets
            if a.get("migration_stage") in ["Hybrid PQC Tested", "Fully Migrated"]
        )
        readiness_score = round((migrated_count / len(assets)) * 100, 1)

        stage_breakdown: Dict[str, int] = {}
        for a in assets:
            stage = a.get("migration_stage", "Discovery")
            stage_breakdown[stage] = stage_breakdown.get(stage, 0) + 1

        if readiness_score >= 85:
            tier = "LOW_QUANTUM_EXPOSURE"
        elif readiness_score >= 50:
            tier = "MODERATE_TRANSITION"
        else:
            tier = "HIGH_HNDL_RISK"

        return {
            "standards_referenced": PQCScannerService.PQC_STANDARDS,
            "total_cryptographic_assets": len(assets),
            "quantum_safe_assets_count": migrated_count,
            "pqc_migration_readiness_pct": readiness_score,
            "quantum_risk_tier": tier,
            "stage_breakdown": stage_breakdown,
            "target_deadline": "2027 Full Transition Baseline",
            "recommended_next_step": "Deploy hybrid TLS 1.3 with X25519MLKEM768 key exchange on external reverse proxies and migrate Root PKI to ML-DSA-87."
        }
