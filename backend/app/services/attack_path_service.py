"""Continuous Attack Path & Blast Radius Correlation Engine (v2027.36).

Correlates live DB records across:
- ExposureVulnerability (CISA KEV / EPSS CVEs)
- PentestFinding (exploitable API/Cloud/AD/OT findings)
- ITDRThreatEvent & IdentityFabricNode (privileged identity & excessive privileges)
- CTEMAsset & SecurityIncident (crown jewels & active triage)
- DetectionRule (MITRE ATT&CK v16.1 defensive coverage)

Computes multi-hop attack paths, blast radius, and single highest-leverage choke points.
"""

from collections import Counter
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.csma import IdentityFabricNode
from app.models.defensive import DetectionRule, SecurityIncident
from app.models.offensive import ExposureVulnerability, PentestFinding
from app.models.platform_pillars import CTEMAsset, ITDRThreatEvent


def _severity_from_score(score: float) -> str:
    if score >= 85:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 50:
        return "Medium"
    return "Low"


def analyze_attack_paths(
    db: Session,
    min_score: float = 0.0,
    severity: Optional[str] = None,
    asset_query: Optional[str] = None,
) -> Dict[str, Any]:
    vulns = db.query(ExposureVulnerability).all()
    assets = db.query(CTEMAsset).all()
    identities = db.query(IdentityFabricNode).all()
    itdr_events = db.query(ITDRThreatEvent).all()
    incidents = db.query(SecurityIncident).all()
    findings = db.query(PentestFinding).all()
    rules = db.query(DetectionRule).all()

    covered_mitre = {r.mitre_mapping.split(".")[0].upper() for r in rules if r.mitre_mapping}
    priv_nodes = [n for n in identities if n.excessive_privilege_flag or (n.risk_signal_score or 0) >= 60]
    if not priv_nodes:
        priv_nodes = identities[:2]

    crown_assets = sorted(
        assets,
        key=lambda a: (
            2 if (a.data_classification or "").lower() in ("cui", "restricted") else 0,
            float(a.risk_score or 0),
        ),
        reverse=True,
    )
    primary_crowns = crown_assets[:4] if crown_assets else []

    paths: List[Dict[str, Any]] = []
    choke_counter: Counter = Counter()
    choke_meta: Dict[str, Dict[str, Any]] = {}

    def register_choke(choke_id: str, label: str, kind: str, target: str, recommendation: str, path_score: float):
        choke_counter[choke_id] += 1
        meta = choke_meta.setdefault(
            choke_id,
            {
                "choke_id": choke_id,
                "label": label,
                "control_type": kind,
                "target": target,
                "recommendation": recommendation,
                "max_path_risk": 0.0,
                "paths_broken": 0,
            },
        )
        meta["max_path_risk"] = max(meta["max_path_risk"], path_score)

    # 1. Correlate unverified / critical KEV CVEs -> Privileged Identity -> Crown Jewel
    open_vulns = sorted(
        vulns,
        key=lambda v: (
            1 if v.fix_verification_status != "Fix Verified" else 0,
            1 if v.is_in_cisa_kev else 0,
            float(v.epss_score or 0),
            float(v.cvss_score or 0),
        ),
        reverse=True,
    )[:6]

    for idx, v in enumerate(open_vulns):
        pivot = priv_nodes[idx % len(priv_nodes)] if priv_nodes else None
        crown = primary_crowns[idx % len(primary_crowns)] if primary_crowns else None
        verified = v.fix_verification_status == "Fix Verified"

        base = (float(v.cvss_score or 5.0) * 5.2) + (float(v.epss_score or 0.1) * 32.0)
        if v.is_in_cisa_kev:
            base += 10.0
        if verified:
            base -= 36.0
        if pivot and pivot.excessive_privilege_flag:
            base += 6.0
        score = round(max(18.0, min(99.0, base)), 1)
        sev = _severity_from_score(score)

        mitre_chain = ["T1190", "T1078", "T1021", "T1041"]
        detected_steps = sum(1 for m in mitre_chain if m in covered_mitre)
        hops = [
            {"stage": "Initial Access", "node": f"{v.cve_id} ({v.affected_asset})", "mitre": "T1190", "status": "Patched" if verified else ("KEV Active" if v.is_in_cisa_kev else "Exposed")},
            {"stage": "Privilege Pivot", "node": pivot.principal_name if pivot else "IAM-Service-Account", "mitre": "T1078", "status": "Excessive Privilege" if (pivot and pivot.excessive_privilege_flag) else "Active"},
            {"stage": "Crown Jewel Impact", "node": crown.name if crown else "Core Data Enclave", "mitre": "T1041", "status": crown.data_classification if crown else "Restricted"},
        ]

        path_id = f"AP-KEV-{idx + 1:02d}"
        choke_cve = f"CHK-{v.cve_id}"
        register_choke(
            choke_cve,
            f"Patch / Virtual Patch {v.cve_id} em {v.affected_asset}",
            "Vulnerability Patch",
            v.affected_asset,
            f"Aplicar correção emergencial para {v.cve_id} (CVSS {v.cvss_score}, EPSS {round((v.epss_score or 0)*100, 1)}%) e validar via re-scan CTEM.",
            score,
        )
        if pivot:
            choke_id = f"CHK-IAM-{pivot.node_id}"
            register_choke(
                choke_id,
                f"Menor Privilégio / CAEP em {pivot.principal_name}",
                "Identity Hardening",
                pivot.principal_name,
                f"Revogar privilégios excessivos em {pivot.principal_name} ({pivot.source_idp}) e exigir Passkey FIDO2 + sessão curta.",
                score,
            )

        paths.append({
            "path_id": path_id,
            "title": f"{v.cve_id} → {pivot.principal_name if pivot else 'Service Identity'} → {crown.name if crown else 'Core Asset'}",
            "category": "External Exposure → Privilege Escalation",
            "risk_score": score,
            "severity": sev,
            "is_active_risk": not verified,
            "blast_radius_assets": 2 + (1 if crown and crown.data_classification in ("CUI", "Restricted") else 0) + (1 if pivot and pivot.excessive_privilege_flag else 0),
            "detection_coverage_pct": round((detected_steps / len(mitre_chain)) * 100, 1),
            "hops": hops,
            "choke_point_id": choke_cve,
            "source_ref": v.cve_id,
        })

    # 2. Correlate open Pentest Findings & ITDR Events -> Critical Assets
    open_findings = [f for f in findings if f.retesting_status != "Retested & Verified"][:3]
    for idx, f in enumerate(open_findings):
        itdr = itdr_events[idx % len(itdr_events)] if itdr_events else None
        crown = primary_crowns[(idx + 1) % len(primary_crowns)] if primary_crowns else None
        sev_bonus = {"Critical": 88.0, "High": 78.0, "Medium": 60.0, "Low": 42.0}.get(f.severity, 65.0)
        if itdr and (itdr.risk_score or 0) >= 75:
            sev_bonus += 6.0
        score = round(min(97.0, sev_bonus), 1)
        choke_id = f"CHK-PT-{f.finding_code}"
        register_choke(
            choke_id,
            f"Remediar {f.finding_code} ({f.target_asset})",
            "AppSec / Architecture Fix",
            f.target_asset,
            f.fix_guidance[:180],
            score,
        )
        paths.append({
            "path_id": f"AP-PT-{idx + 1:02d}",
            "title": f"{f.finding_code} → {itdr.identity_principal if itdr else 'Lateral Pivot'} → {crown.name if crown else f.target_asset}",
            "category": f"{f.test_type} → Lateral Movement",
            "risk_score": score,
            "severity": _severity_from_score(score),
            "is_active_risk": True,
            "blast_radius_assets": 3 if score >= 80 else 2,
            "detection_coverage_pct": 75.0 if "T1078" in covered_mitre else 50.0,
            "hops": [
                {"stage": "Exploit Vector", "node": f"{f.finding_code} ({f.target_asset})", "mitre": "T1558" if "Kerberoast" in f.title else "T1190", "status": f.retesting_status},
                {"stage": "Identity / Session", "node": itdr.identity_principal if itdr else "Domain / API Token", "mitre": itdr.mitre_technique if (itdr and itdr.mitre_technique) else "T1078", "status": itdr.threat_type if itdr else "Lateral Pivot"},
                {"stage": "Target Impact", "node": crown.name if crown else f.target_asset, "mitre": "T1565", "status": crown.data_classification if crown else "Internal"},
            ],
            "choke_point_id": choke_id,
            "source_ref": f.finding_code,
        })

    # 3. Correlate Active Incidents into summary visibility
    active_incidents = [i for i in incidents if i.status != "Closed"]

    # Optional filters
    filtered = []
    for p in paths:
        if p["risk_score"] < min_score:
            continue
        if severity and p["severity"].lower() != severity.lower():
            continue
        if asset_query:
            q = asset_query.lower()
            hay = f"{p['title']} {' '.join(h['node'] for h in p['hops'])}".lower()
            if q not in hay:
                continue
        filtered.append(p)

    filtered.sort(key=lambda x: x["risk_score"], reverse=True)

    chokes = []
    for cid, meta in choke_meta.items():
        meta["paths_broken"] = choke_counter[cid]
        chokes.append(meta)
    chokes.sort(key=lambda c: (c["paths_broken"], c["max_path_risk"]), reverse=True)

    critical_paths = sum(1 for p in filtered if p["severity"] == "Critical" and p["is_active_risk"])
    max_blast = max((p["blast_radius_assets"] for p in filtered), default=0)

    return {
        "total_paths": len(filtered),
        "active_risk_paths": sum(1 for p in filtered if p["is_active_risk"]),
        "critical_active_paths": critical_paths,
        "max_blast_radius_assets": max_blast,
        "active_incidents_correlated": len(active_incidents),
        "top_choke_points": chokes[:6],
        "paths": filtered,
    }
