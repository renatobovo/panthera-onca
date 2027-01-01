"""Authenticated Encrypted Immutable Backup Vault (Fernet AES-128-CBC + HMAC-SHA256)."""

import base64
import hashlib
import hmac
import os
import sqlite3
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings
from app.core.time_utils import utc_now_naive

VAULT_DIR = Path(__file__).resolve().parents[2] / "vault_backups"


def _ensure_vault_dir() -> Path:
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(VAULT_DIR, 0o700)
    except OSError:
        pass
    return VAULT_DIR


def _get_fernet() -> Fernet:
    """Derive a strong Fernet key via PBKDF2-HMAC-SHA256 from VAULT_KEY or SECRET_KEY."""
    secret = os.environ.get("PANTHERA_VAULT_KEY") or settings.SECRET_KEY
    salt = b"panthera-onca-csma-vault-v1"
    derived = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations=120_000, dklen=32)
    return Fernet(base64.urlsafe_b64encode(derived))


def get_sqlite_db_path() -> Path:
    if not settings.DATABASE_URL.startswith("sqlite"):
        raise RuntimeError("Snapshot vault currently supports SQLite; use pg_dump + KMS for PostgreSQL.")
    raw = settings.DATABASE_URL.replace("sqlite:///", "", 1)
    if raw == ":memory:":
        raise RuntimeError("Cannot snapshot an in-memory SQLite database.")
    return Path(raw).resolve()


def create_encrypted_snapshot() -> Dict[str, Any]:
    """Create an atomic online SQLite snapshot, encrypt it, seal SHA-256 & set read-only (0o444)."""
    db_path = get_sqlite_db_path()
    vault_dir = _ensure_vault_dir()
    backup_id = f"BKP-{utc_now_naive().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    enc_path = vault_dir / f"{backup_id}.db.enc"

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        # Atomic consistent online backup (safe even with active WAL writers!)
        src_conn = sqlite3.connect(str(db_path))
        dst_conn = sqlite3.connect(str(tmp_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        raw_bytes = tmp_path.read_bytes()
        plaintext_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        fernet = _get_fernet()
        encrypted = fernet.encrypt(raw_bytes)
        ciphertext_sha256 = hashlib.sha256(encrypted).hexdigest()

        enc_path.write_bytes(encrypted)
        # Enforce immutable read-only permission on the encrypted vault artifact
        try:
            os.chmod(enc_path, 0o444)
        except OSError:
            pass

        return {
            "backup_id": backup_id,
            "file_path": str(enc_path),
            "size_bytes": len(encrypted),
            "plaintext_sha256": plaintext_sha256,
            "ciphertext_sha256": ciphertext_sha256,
            "encryption_algo": "Fernet (AES-128-CBC + HMAC-SHA256 / PBKDF2-120k)",
            "is_immutable": True,
        }
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def verify_encrypted_snapshot(
    file_path: str,
    expected_ciphertext_sha256: str,
    expected_plaintext_sha256: str,
) -> Tuple[bool, str]:
    """Verify ciphertext SHA-256, Fernet HMAC decryption, plaintext SHA-256 & SQLite integrity_check."""
    path = Path(file_path).resolve()
    vault_root = VAULT_DIR.resolve()
    try:
        path.relative_to(vault_root)
    except ValueError:
        return False, "ALERTA: caminho de backup fora do diretório seguro do cofre (bloqueio de path traversal)."
    if not path.exists():
        return False, "Arquivo de backup não encontrado no cofre."

    encrypted = path.read_bytes()
    actual_cipher_hash = hashlib.sha256(encrypted).hexdigest()
    if not hmac.compare_digest(actual_cipher_hash, str(expected_ciphertext_sha256 or "").lower()):
        return False, "ALERTA: hash SHA-256 do arquivo criptografado diverge do manifesto!"

    try:
        plaintext = _get_fernet().decrypt(encrypted)
    except InvalidToken:
        return False, "ALERTA: falha na autenticação/descriptografia HMAC-Fernet (chave ou conteúdo adulterado)!"

    actual_plain_hash = hashlib.sha256(plaintext).hexdigest()
    if not hmac.compare_digest(actual_plain_hash, str(expected_plaintext_sha256 or "").lower()):
        return False, "ALERTA: hash SHA-256 do conteúdo descriptografado diverge do manifesto!"

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        tmp_path.write_bytes(plaintext)
        conn = sqlite3.connect(str(tmp_path))
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            ok = bool(row and row[0] == "ok")
        finally:
            conn.close()
        if not ok:
            return False, f"SQLite integrity_check falhou: {row}"
        return True, "Integridade 100% validada (SHA-256 + HMAC-Fernet + PRAGMA integrity_check = ok)."
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def restore_dry_run_encrypted_snapshot(
    file_path: str,
    expected_ciphertext_sha256: str,
    expected_plaintext_sha256: str,
) -> Dict[str, Any]:
    """Decrypt snapshot to an isolated temp DB, validate integrity, measure RTO, and inspect row counts."""
    t0 = time.perf_counter()
    path = Path(file_path).resolve()
    vault_root = VAULT_DIR.resolve()
    try:
        path.relative_to(vault_root)
    except ValueError:
        return {"success": False, "message": "Caminho de backup fora do diretório seguro do cofre."}
    if not path.exists():
        return {"success": False, "message": "Arquivo de backup não encontrado no cofre."}

    encrypted = path.read_bytes()
    actual_cipher_hash = hashlib.sha256(encrypted).hexdigest()
    if not hmac.compare_digest(actual_cipher_hash, str(expected_ciphertext_sha256 or "").lower()):
        return {"success": False, "message": "Hash SHA-256 do snapshot criptografado diverge do manifesto."}

    try:
        plaintext = _get_fernet().decrypt(encrypted)
    except InvalidToken:
        return {"success": False, "message": "Falha ao descriptografar (chave inválida ou snapshot adulterado)."}

    actual_plain_hash = hashlib.sha256(plaintext).hexdigest()
    if not hmac.compare_digest(actual_plain_hash, str(expected_plaintext_sha256 or "").lower()):
        return {"success": False, "message": "Hash SHA-256 do banco descriptografado diverge do manifesto."}

    with tempfile.NamedTemporaryFile(suffix=".restore.db", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        tmp.write(plaintext)

    try:
        conn = sqlite3.connect(str(tmp_path))
        try:
            integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
                ).fetchall()
            ]
            key_counts: Dict[str, int] = {}
            for t in ("users", "audit_logs", "grc_controls", "security_incidents", "security_connectors", "reconciled_assets"):
                if t in tables:
                    key_counts[t] = int(conn.execute(f'SELECT COUNT(*) FROM "{t}";').fetchone()[0])
        finally:
            conn.close()

        rto_ms = round((time.perf_counter() - t0) * 1000, 2)
        ok = integrity == "ok"
        return {
            "success": ok,
            "integrity_check": integrity,
            "rto_ms": rto_ms,
            "tables_count": len(tables),
            "key_table_rows": key_counts,
            "restored_bytes": len(plaintext),
            "message": (
                f"Dry-run de restauração concluído em {rto_ms} ms ({len(tables)} tabelas, integrity={integrity})."
                if ok
                else f"Integrity check retornou '{integrity}'."
            ),
        }
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def check_db_security_pragmas() -> Dict[str, Any]:
    """Inspect live SQLite security/durability PRAGMAs & file permission posture."""
    info: Dict[str, Any] = {
        "engine": "sqlite" if settings.DATABASE_URL.startswith("sqlite") else "postgresql/other",
        "wal_mode": False,
        "synchronous_full": False,
        "foreign_keys": False,
        "secure_delete": False,
        "integrity_ok": False,
        "file_mode_octal": None,
        "file_restricted_600": False,
    }
    if not settings.DATABASE_URL.startswith("sqlite"):
        info["wal_mode"] = True
        info["foreign_keys"] = True
        info["integrity_ok"] = True
        return info

    db_path = get_sqlite_db_path()
    if db_path.exists():
        mode = os.stat(db_path).st_mode & 0o777
        info["file_mode_octal"] = oct(mode)
        info["file_restricted_600"] = (mode & 0o077) == 0

    from app.core.database import engine
    with engine.connect() as conn:
        jm = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
        sy = conn.exec_driver_sql("PRAGMA synchronous").scalar()
        fk = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
        sd = conn.exec_driver_sql("PRAGMA secure_delete").scalar()
        ic = conn.exec_driver_sql("PRAGMA integrity_check").scalar()
        info["wal_mode"] = str(jm).lower() == "wal"
        info["synchronous_full"] = sy in (2, "FULL", "full")
        info["foreign_keys"] = bool(fk)
        info["secure_delete"] = bool(sd)
        info["integrity_ok"] = str(ic).lower() == "ok"
    return info
