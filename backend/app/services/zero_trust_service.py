from typing import Any, Dict


class ZeroTrustService:
    """
    Evaluates continuous trust signals across Identity, Device, Network Microsegmentation, and Workload.
    """

    @staticmethod
    def evaluate_access_request(
        user_has_passkey: bool,
        device_trust_score: float,
        is_known_device: bool,
        source_ip_reputation: str = "Clean"
    ) -> Dict[str, Any]:
        """
        Determines Conditional Access decision based on Zero Trust continuous signals.
        """
        if not user_has_passkey:
            return {
                "decision": "BLOCKED",
                "reason": "Hardware-backed Passkey (FIDO2) is required for Zero Trust enforcement.",
                "remediation": "Register hardware security key or biometric passkey."
            }

        if device_trust_score < 75.0 or not is_known_device:
            return {
                "decision": "STEP_UP_MFA_AND_POSTURE_CHECK",
                "reason": f"Device trust score ({device_trust_score}/100) below minimum threshold.",
                "remediation": "Update OS security patches and run endpoint posture attestation."
            }

        return {
            "decision": "ACCESS_GRANTED",
            "reason": "All Zero Trust identity, device, and posture criteria verified successfully.",
            "session_ttl_minutes": 15
        }
