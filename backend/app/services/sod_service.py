import hashlib
import hmac
import threading
from typing import Any, Dict, List, Optional

_audit_chain_lock = threading.Lock()
from sqlalchemy.orm import Session

from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.models.governance_ops import RoleDefinition
from app.models.users import AuditLog, User

# Core Segregation of Duties (SoD) rules for a Security Department
SOD_CONFLICT_RULES = [
    {
        "rule_id": "SOD-01",
        "roles": ("red_team_offensive", "blue_team_soc"),
        "severity": "Critical",
        "rationale": "Quem executa testes ofensivos/pentests não deve controlar regras de detecção nem contenção do SOC.",
    },
    {
        "rule_id": "SOD-02",
        "roles": ("grc_auditor", "blue_team_soc"),
        "severity": "Critical",
        "rationale": "Auditores independentes não devem operar/alterar controles defensivos ou incidentes.",
    },
    {
        "rule_id": "SOD-03",
        "roles": ("grc_auditor", "red_team_offensive"),
        "severity": "High",
        "rationale": "Auditores não devem executar exploração ofensiva para manter independência.",
    },
    {
        "rule_id": "SOD-04",
        "roles": ("grc_auditor", "security_architect"),
        "severity": "High",
        "rationale": "Auditores não devem aprovar/alterar políticas Zero Trust, SASE ou PQC que auditam.",
    },
    {
        "rule_id": "SOD-05",
        "roles": ("red_team_offensive", "ciso_grc"),
        "severity": "Medium",
        "rationale": "Quem abre achados críticos não deve alterar sozinho scores executivos de conformidade GRC.",
    },
    {
        "rule_id": "SOD-06",
        "roles": ("blue_team_soc", "ciso_grc"),
        "severity": "Medium",
        "rationale": "Operação de incidentes deve permanecer separada da aprovação executiva de conformidade.",
    },
]


def compute_audit_hash(
    previous_hash: str,
    actor_username: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    details: Optional[str],
    ip_address: str,
) -> str:
    payload = "|".join([
        previous_hash or "GENESIS",
        actor_username or "",
        action or "",
        resource_type or "",
        resource_id or "",
        details or "",
        ip_address or "",
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_chained_audit_log(
    db: Session,
    actor_username: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: str = "127.0.0.1",
    http_method: Optional[str] = None,
    endpoint_path: Optional[str] = None,
    status_code: Optional[int] = None,
    user_agent: Optional[str] = None,
) -> AuditLog:
    with _audit_chain_lock:
        last = db.query(AuditLog).filter(AuditLog.event_hash.isnot(None)).order_by(AuditLog.id.desc()).first()
        prev_hash = last.event_hash if (last and last.event_hash) else "GENESIS"
        ev_hash = compute_audit_hash(prev_hash, actor_username, action, resource_type, resource_id, details, ip_address)
        entry = AuditLog(
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
            ip_address=ip_address,
            http_method=http_method,
            endpoint_path=endpoint_path,
            status_code=status_code,
            user_agent=(user_agent or "")[:250] if user_agent else None,
            previous_hash=prev_hash,
            event_hash=ev_hash,
        )
        db.add(entry)
        return entry


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    entries = db.query(AuditLog).filter(AuditLog.event_hash.isnot(None)).order_by(AuditLog.id.asc()).all()
    if not entries:
        return {"valid": True, "checked_records": 0, "broken_at_id": None, "message": "No hash-chained records yet."}
    expected_prev = "GENESIS"
    for e in entries:
        if not hmac.compare_digest(str(e.previous_hash or ""), expected_prev):
            return {
                "valid": False,
                "checked_records": len(entries),
                "broken_at_id": e.id,
                "message": f"Chain break detected at audit log id={e.id} (previous_hash mismatch).",
            }
        recomputed = compute_audit_hash(
            e.previous_hash, e.actor_username, e.action, e.resource_type, e.resource_id, e.details, e.ip_address
        )
        if not hmac.compare_digest(str(e.event_hash or ""), recomputed):
            return {
                "valid": False,
                "checked_records": len(entries),
                "broken_at_id": e.id,
                "message": f"Tampering detected at audit log id={e.id} (event_hash mismatch).",
            }
        expected_prev = e.event_hash
    return {
        "valid": True,
        "checked_records": len(entries),
        "head_hash": expected_prev,
        "broken_at_id": None,
        "message": f"Integrity verified across {len(entries)} hash-chained audit record(s).",
    }


def evaluate_sod_matrix(db: Session) -> Dict[str, Any]:
    users = db.query(User).all()
    role_defs = {r.role_key: r for r in db.query(RoleDefinition).all()}

    role_checks = []
    for role_enum in UserRole:
        rk = role_enum.value
        perms = set(ROLE_PERMISSIONS.get(role_enum, []))
        rdef = role_defs.get(rk)
        if rdef and rdef.permissions_csv:
            perms = {p.strip() for p in rdef.permissions_csv.split(",") if p.strip()}
        conflicts = []
        if "*" not in perms:
            has_def_write = any(p in perms for p in ("defensive:write", "defensive:contain"))
            has_off_write = any(p in perms for p in ("offensive:write", "offensive:emulate"))
            has_grc_write = "grc:write" in perms
            has_arch_write = "architecture:write" in perms
            if has_def_write and has_off_write:
                conflicts.append("SOD-01: Combines Blue Team and Red Team write permissions.")
            if has_def_write and has_grc_write:
                conflicts.append("SOD-06: Combines SOC operation and GRC compliance approval.")
            if has_off_write and has_grc_write:
                conflicts.append("SOD-05: Combines Red Team testing and GRC compliance approval.")
            if rk == "grc_auditor" and (has_def_write or has_off_write or has_arch_write or has_grc_write):
                conflicts.append("SOD-02/03/04: Independent Auditor must remain read-only.")

        role_users = [u.username for u in users if u.role == rk and u.is_active]
        role_checks.append({
            "role_key": rk,
            "display_name": rdef.display_name if rdef else rk,
            "active_users_count": len(role_users),
            "active_users": role_users,
            "permissions": sorted(perms),
            "sod_compliant": len(conflicts) == 0,
            "conflicts": conflicts,
        })

    admin_count = sum(1 for u in users if u.role == "admin" and u.is_active)
    total_conflicts = sum(len(r["conflicts"]) for r in role_checks)
    return {
        "sod_enforced": total_conflicts == 0,
        "total_role_conflicts": total_conflicts,
        "active_admin_accounts": admin_count,
        "admin_least_privilege_note": "Recomendado manter <= 2 contas Admin ativas com Passkey FIDO2." if admin_count > 2 else "Quantidade de contas Admin dentro da boa prática.",
        "conflict_rules": SOD_CONFLICT_RULES,
        "roles_audit": role_checks,
    }
