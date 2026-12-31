"""Asymmetric Ed25519 Signing & Offline Verification for Auditor Evidence Packs (v2027.36)."""

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.core.time_utils import utc_now_naive

_KEY_FILE = Path(__file__).resolve().parent.parent.parent / "instance" / "evidence_ed25519.pem"


def _normalize_numbers(obj: Any) -> Any:
    """Normalize integral floats (e.g., 90.0 -> 90) so JS/Node/Go JSON.stringify matches Python (RFC 8785 style)."""
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, float) and obj.is_integer():
        return int(obj)
    if isinstance(obj, dict):
        return {k: _normalize_numbers(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_numbers(v) for v in obj]
    return obj


def canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    """Deterministic RFC-8785-compatible canonical UTF-8 JSON representation for cross-language hashing/signing."""
    normalized = _normalize_numbers(payload)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_or_create_private_key() -> Ed25519PrivateKey:
    env_pem = os.environ.get("PANTHERA_EVIDENCE_SIGNING_KEY")
    if env_pem:
        return serialization.load_pem_private_key(env_pem.encode("utf-8"), password=None)
    if _KEY_FILE.exists():
        return serialization.load_pem_private_key(_KEY_FILE.read_bytes(), password=None)
    _KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pem_bytes = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _KEY_FILE.write_bytes(pem_bytes)
    try:
        os.chmod(_KEY_FILE, 0o600)
    except OSError:
        pass
    return priv


def get_public_key_info() -> Tuple[str, str]:
    priv = _load_or_create_private_key()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp = hashlib.sha256(pub_pem).hexdigest()[:24].upper()
    return pub_pem.decode("utf-8"), f"ED25519:{fp}"


def sign_evidence_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    priv = _load_or_create_private_key()
    pub_pem, key_fp = get_public_key_info()
    canon = canonical_json_bytes(payload)
    digest = hashlib.sha256(canon).hexdigest()
    sig = priv.sign(canon)
    return {
        "algorithm": "Ed25519",
        "key_fingerprint": key_fp,
        "public_key_pem": pub_pem,
        "canonical_sha256": digest,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "signed_at": utc_now_naive().isoformat() + "Z",
        "payload": payload,
    }


def verify_signed_evidence(envelope: Dict[str, Any]) -> Dict[str, Any]:
    try:
        payload = envelope["payload"]
        sig_b64 = envelope["signature_b64"]
        claimed_sha = envelope["canonical_sha256"]
        pub_pem = envelope.get("public_key_pem")
        if not pub_pem:
            pub_pem, _ = get_public_key_info()
        canon = canonical_json_bytes(payload)
        computed_sha = hashlib.sha256(canon).hexdigest()
        if computed_sha != claimed_sha:
            return {
                "valid": False,
                "reason": "Canonical SHA-256 mismatch — payload was modified after signing.",
                "computed_sha256": computed_sha,
                "claimed_sha256": claimed_sha,
            }
        pub = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            return {"valid": False, "reason": "Provided public key is not Ed25519."}
        pub.verify(base64.b64decode(sig_b64), canon)
        fp = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()[:24].upper()
        return {
            "valid": True,
            "algorithm": "Ed25519",
            "key_fingerprint": f"ED25519:{fp}",
            "verified_sha256": computed_sha,
            "message": "Assinatura Ed25519 e digest SHA-256 verificados com sucesso (integridade íntegra).",
        }
    except InvalidSignature:
        return {"valid": False, "reason": "Assinatura Ed25519 inválida — possível adulteração!"}
    except Exception as exc:
        return {"valid": False, "reason": f"Envelope inválido: {exc}"}
