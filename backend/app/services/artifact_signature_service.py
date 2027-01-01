"""Cryptographic SBOM & Artifact Signature Verification Service.

Supports honest, real cryptographic verification using `cryptography`:
- Canonical SHA-256 digest computation (deterministic JSON, excluding embedded `signature` key).
- Ed25519 detached signatures (PEM or raw base64 32-byte public key).
- ECDSA (P-256 / P-384 + SHA-256) detached signatures (matches Cosign / Sigstore key format).
- RSA (PSS or PKCS1v15 + SHA-256) detached signatures.
- Cosign / Sigstore bundle parsing (`messageSignature.signature`, `messageSignature.messageDigest.digest`,
  `verificationMaterial.publicKey` / `verificationMaterial.x509CertificateChain`).
- HMAC-SHA256 ONLY when an explicit shared secret is supplied (clearly marked symmetric).

Honesty invariant:
- Never marks an unsigned or keyless artifact as `verified`.
- Distinct statuses: `verified`, `invalid`, `unsigned`, `unverified_missing_key`, `unsupported_algorithm`.
"""

import base64
import hashlib
import hmac
import json
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificate


def canonical_artifact_bytes(payload: Any) -> bytes:
    """Serialize payload deterministically while excluding top-level `signature` envelope."""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    if isinstance(payload, dict):
        cleaned = {k: v for k, v in payload.items() if k != "signature"}
    else:
        cleaned = payload
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _decode_b64_or_hex(value: str) -> bytes:
    cleaned = value.strip()
    try:
        return base64.b64decode(cleaned, validate=True)
    except Exception:  # noqa: S110
        pass
    # Handle URL-safe base64 without strict padding
    try:
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        return base64.urlsafe_b64decode(padded)
    except Exception:  # noqa: S110
        pass
    return bytes.fromhex(cleaned)


def _load_public_key(
    public_key_pem: Optional[str] = None,
    certificate_pem: Optional[str] = None,
    raw_ed25519_b64: Optional[str] = None,
) -> Tuple[Any, str]:
    """Load public key and return (key_object, sha256_fingerprint_short)."""
    if public_key_pem:
        pem_bytes = public_key_pem.strip().encode("utf-8")
        if b"BEGIN CERTIFICATE" in pem_bytes:
            cert = load_pem_x509_certificate(pem_bytes)
            key = cert.public_key()
        else:
            key = serialization.load_pem_public_key(pem_bytes)
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return key, f"sha256:{hashlib.sha256(der).hexdigest()[:24]}"

    if certificate_pem:
        raw = certificate_pem.strip()
        if "BEGIN CERTIFICATE" in raw:
            cert = load_pem_x509_certificate(raw.encode("utf-8"))
        else:
            cert = load_der_x509_certificate(_decode_b64_or_hex(raw))
        key = cert.public_key()
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return key, f"sha256:{hashlib.sha256(der).hexdigest()[:24]}"

    if raw_ed25519_b64:
        raw_bytes = _decode_b64_or_hex(raw_ed25519_b64)
        key = ed25519.Ed25519PublicKey.from_public_bytes(raw_bytes)
        return key, f"sha256:{hashlib.sha256(raw_bytes).hexdigest()[:24]}"

    raise ValueError("No public key or certificate supplied.")


def _extract_bundle_fields(payload: Any, signature_bundle: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Normalize detached signature_bundle, Cosign/Sigstore bundle, or embedded CycloneDX signature."""
    extracted: Dict[str, Any] = {
        "has_signature": False,
        "format": "none",
        "algorithm": None,
        "signature": None,
        "public_key_pem": None,
        "certificate_pem": None,
        "raw_ed25519_b64": None,
        "hmac_secret": None,
        "expected_sha256": None,
        "key_id": None,
    }

    src = signature_bundle if isinstance(signature_bundle, dict) else {}

    # 1. Explicit Cosign / Sigstore bundle format inside signature_bundle["cosign_bundle"] or root
    cosign = src.get("cosign_bundle") if isinstance(src.get("cosign_bundle"), dict) else None
    if cosign is None and "messageSignature" in src:
        cosign = src
    if cosign:
        msg_sig = cosign.get("messageSignature") or {}
        if msg_sig.get("signature"):
            extracted["has_signature"] = True
            extracted["format"] = "sigstore_cosign_bundle"
            extracted["signature"] = msg_sig["signature"]
            digest_obj = msg_sig.get("messageDigest") or {}
            if digest_obj.get("digest"):
                try:
                    raw_dig = _decode_b64_or_hex(str(digest_obj["digest"]))
                    extracted["expected_sha256"] = raw_dig.hex()
                except Exception:
                    extracted["expected_sha256"] = str(digest_obj["digest"]).lower()
            vm = cosign.get("verificationMaterial") or {}
            x509_chain = (vm.get("x509CertificateChain") or {}).get("certificates") or []
            if x509_chain and isinstance(x509_chain[0], dict):
                raw_cert = x509_chain[0].get("rawBytes")
                if raw_cert:
                    extracted["certificate_pem"] = raw_cert
            pub_hint = (vm.get("publicKey") or {}).get("hint")
            if pub_hint:
                extracted["key_id"] = str(pub_hint)

    # 2. Direct detached signature fields
    if src.get("signature"):
        extracted["has_signature"] = True
        if extracted["format"] == "none":
            extracted["format"] = "detached"
        extracted["signature"] = src.get("signature")
    if src.get("algorithm"):
        extracted["algorithm"] = str(src["algorithm"]).strip()
    if src.get("public_key_pem"):
        extracted["public_key_pem"] = src["public_key_pem"]
    if src.get("certificate_pem"):
        extracted["certificate_pem"] = src["certificate_pem"]
    if src.get("raw_ed25519_b64"):
        extracted["raw_ed25519_b64"] = src["raw_ed25519_b64"]
    if src.get("hmac_secret"):
        extracted["hmac_secret"] = src["hmac_secret"]
    if src.get("digest_sha256") or src.get("expected_sha256"):
        extracted["expected_sha256"] = str(src.get("digest_sha256") or src.get("expected_sha256")).strip().lower()
    if src.get("key_id"):
        extracted["key_id"] = str(src["key_id"])

    # 3. Embedded CycloneDX `signature` object (if no explicit detached bundle was provided)
    if not extracted["has_signature"] and isinstance(payload, dict) and isinstance(payload.get("signature"), dict):
        cdx_sig = payload["signature"]
        if cdx_sig.get("value"):
            extracted["has_signature"] = True
            extracted["format"] = "cyclonedx_embedded"
            extracted["signature"] = cdx_sig["value"]
            extracted["algorithm"] = cdx_sig.get("algorithm") or extracted["algorithm"]
            extracted["key_id"] = cdx_sig.get("keyId") or extracted["key_id"]
            pk = cdx_sig.get("publicKey") or {}
            if isinstance(pk, dict) and pk.get("x") and pk.get("kty") == "OKP" and pk.get("crv") == "Ed25519":
                extracted["raw_ed25519_b64"] = pk["x"]

    return extracted


def verify_artifact_signature(
    payload: Any,
    signature_bundle: Optional[Dict[str, Any]] = None,
    raw_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Verify canonical SHA-256 digest and cryptographic signature for an SBOM or artifact."""
    data = raw_bytes if raw_bytes is not None else canonical_artifact_bytes(payload)
    computed_sha256 = compute_sha256(data)
    meta = _extract_bundle_fields(payload, signature_bundle)

    result: Dict[str, Any] = {
        "verified": False,
        "status": "unsigned",
        "format": meta["format"],
        "algorithm": meta["algorithm"],
        "artifact_sha256": computed_sha256,
        "expected_sha256": meta["expected_sha256"],
        "digest_match": None,
        "signer_fingerprint": None,
        "key_id": meta["key_id"],
        "trust_note": "Assinatura não fornecida. Artefato aceito apenas como NÃO VERIFICADO (unsigned).",
    }

    # Verify optional expected digest even when unsigned
    if meta["expected_sha256"]:
        exp = meta["expected_sha256"].replace("sha256:", "")
        match = hmac.compare_digest(computed_sha256.lower(), exp.lower())
        result["digest_match"] = match
        if not match:
            result["status"] = "invalid"
            result["trust_note"] = (
                f"FALHA DE INTEGRIDADE: digest SHA-256 divergente "
                f"(esperado {exp[:16]}..., calculado {computed_sha256[:16]}...)."
            )
            return result

    if not meta["has_signature"]:
        if result["digest_match"] is True:
            result["status"] = "digest_only_unsigned"
            result["trust_note"] = "Digest SHA-256 confere, mas não há assinatura criptográfica (proveniência não provada)."
        return result

    algo_upper = (meta["algorithm"] or "").upper()
    try:
        sig_bytes = _decode_b64_or_hex(str(meta["signature"]))
    except Exception:
        result["status"] = "invalid"
        result["trust_note"] = "Assinatura malformada (não é base64 nem hexadecimal válido)."
        return result

    # Symmetric HMAC-SHA256 (only if explicit secret provided)
    if algo_upper in ("HMAC-SHA256", "HS256", "HMAC"):
        if not meta["hmac_secret"]:
            result["status"] = "unverified_missing_key"
            result["trust_note"] = "Assinatura HMAC-SHA256 presente, mas nenhum segredo compartilhado foi fornecido."
            return result
        mac = hmac.new(str(meta["hmac_secret"]).encode("utf-8"), data, hashlib.sha256).digest()
        if hmac.compare_digest(mac, sig_bytes):
            result["verified"] = True
            result["status"] = "verified"
            result["algorithm"] = "HMAC-SHA256"
            result["signer_fingerprint"] = f"hmac-sha256:{hashlib.sha256(str(meta['hmac_secret']).encode('utf-8')).hexdigest()[:16]}"
            result["trust_note"] = "Assinatura HMAC-SHA256 válida (simétrica; recomende Ed25519/ECDSA/Cosign para não-repúdio)."
        else:
            result["status"] = "invalid"
            result["trust_note"] = "ALERTA: assinatura HMAC-SHA256 inválida — artefato possivelmente adulterado."
        return result

    # Asymmetric verification (Ed25519 / ECDSA / RSA)
    if not (meta["public_key_pem"] or meta["certificate_pem"] or meta["raw_ed25519_b64"]):
        result["status"] = "unverified_missing_key"
        result["trust_note"] = (
            "Assinatura detectada, mas nenhuma chave pública/certificado confiável foi fornecido para validação matemática."
        )
        return result

    try:
        pub_key, fingerprint = _load_public_key(
            public_key_pem=meta["public_key_pem"],
            certificate_pem=meta["certificate_pem"],
            raw_ed25519_b64=meta["raw_ed25519_b64"],
        )
    except Exception as exc:
        result["status"] = "invalid"
        result["trust_note"] = f"Chave pública/certificado inválido: {exc}"
        return result

    result["signer_fingerprint"] = fingerprint

    try:
        if isinstance(pub_key, ed25519.Ed25519PublicKey):
            pub_key.verify(sig_bytes, data)
            result["algorithm"] = result["algorithm"] or "Ed25519"
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            pub_key.verify(sig_bytes, data, ec.ECDSA(hashes.SHA256()))
            result["algorithm"] = result["algorithm"] or f"ECDSA-{pub_key.curve.name.upper()}-SHA256"
        elif isinstance(pub_key, rsa.RSAPublicKey):
            if "PSS" in algo_upper:
                pub_key.verify(
                    sig_bytes,
                    data,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.AUTO),
                    hashes.SHA256(),
                )
                result["algorithm"] = result["algorithm"] or "RSA-PSS-SHA256"
            else:
                pub_key.verify(sig_bytes, data, padding.PKCS1v15(), hashes.SHA256())
                result["algorithm"] = result["algorithm"] or "RSA-PKCS1v15-SHA256"
        else:
            result["status"] = "unsupported_algorithm"
            result["trust_note"] = f"Tipo de chave pública não suportado: {type(pub_key).__name__}."
            return result
    except InvalidSignature:
        result["status"] = "invalid"
        result["trust_note"] = "ALERTA CRÍTICO: assinatura criptográfica INVÁLIDA — conteúdo adulterado ou chave incorreta!"
        return result
    except Exception as exc:
        result["status"] = "invalid"
        result["trust_note"] = f"Falha durante verificação criptográfica: {exc}"
        return result

    result["verified"] = True
    result["status"] = "verified"
    result["trust_note"] = f"Assinatura {result['algorithm']} validada matematicamente com sucesso ({fingerprint})."
    return result
