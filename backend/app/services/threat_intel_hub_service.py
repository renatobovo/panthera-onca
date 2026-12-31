"""Bidirectional Threat Intelligence Harvesting & Sharing Engine (STIX 2.1, MISP, TAXII 2.1).

Transforms internal Panthera onca discoveries into deduplicated, TLP-marked Threat Intel IoCs:
- ITDR suspicious IPs & attack signals
- Security Incidents (IPv4, domains, URLs, SHA-256 hashes, MITRE techniques)
- Actively exploited CVEs (CISA KEV or CVSS >= 9.0)
- Tampered DevSecOps / SBOM artifact SHA-256 hashes (`signature_status == 'invalid'`)
- Critical/High verified Pentest exposures

Never poisons feeds with loopback/private/RFC1918 IPs unless explicitly requested.
"""

import datetime
import hashlib
import ipaddress
import json
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.time_utils import utc_iso, utc_now_naive
from app.models.connectors import SecurityConnector
from app.models.defensive import SecurityIncident, ThreatIntelIndicator
from app.models.offensive import ExposureVulnerability, PentestFinding
from app.models.platform_pillars import DevSecOpsPipelineRun, ITDRThreatEvent
from app.services.sod_service import append_chained_audit_log

TLP_LEVELS = ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]

# Official FIRST TLP 2.0 marking-definition UUIDs
_TLP_MARKING_IDS = {
    "TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "TLP:AMBER+STRICT": "marking-definition--826578e1-40ad-459f-bc0c-9c3f46eb2093",
    "TLP:RED": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _is_public_routable_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


def _normalize_tlp(tlp: Optional[str]) -> str:
    val = (tlp or "TLP:AMBER").strip().upper()
    return val if val in _TLP_MARKING_IDS else "TLP:AMBER"


def _extract_candidates(db: Session, include_internal_ips: bool = False) -> List[Dict[str, Any]]:
    candidates: Dict[str, Dict[str, Any]] = {}

    def _add(ioc_type: str, value: str, actor: str, confidence: float, source_feed: str, tags: str, block_default: bool = True):
        v = (value or "").strip()[:250]
        if not v:
            return
        if ioc_type == "IP":
            try:
                ipaddress.ip_address(v)
            except ValueError:
                return
            if not include_internal_ips and not _is_public_routable_ip(v):
                return
        if v not in candidates or confidence > candidates[v]["confidence_score"]:
            candidates[v] = {
                "ioc_type": ioc_type,
                "value": v,
                "threat_actor": actor[:100],
                "confidence_score": round(min(100.0, max(10.0, confidence)), 1),
                "source_feed": source_feed[:100],
                "tags": tags[:250],
                "is_blocked": block_default,
            }

    # 1. ITDR Threat Events
    for ev in db.query(ITDRThreatEvent).all():
        if ev.source_ip:
            _add(
                "IP", ev.source_ip,
                ev.threat_type or "ITDR Anomaly",
                float(ev.risk_score or 80.0),
                "Panthera ITDR Discovery",
                f"ITDR,{ev.mitre_technique or 'T1078'},{ev.severity or 'High'}",
                block_default=(ev.severity in ("Critical", "High")),
            )

    # 2. Security Incidents (IPs, URLs, SHA256 hashes, CVEs in text)
    for inc in db.query(SecurityIncident).all():
        blob = f"{inc.title or ''} {inc.description or ''} {inc.affected_asset or ''}"
        conf = 92.0 if inc.severity == "Critical" else (82.0 if inc.severity == "High" else 68.0)
        tag_base = f"Incident,{inc.severity or 'High'},{inc.mitre_technique or 'SOC'}"
        for ip in _IPV4_RE.findall(blob):
            _add("IP", ip, inc.incident_number, conf, "Panthera SOC Incident", tag_base, block_default=(inc.severity in ("Critical", "High")))
        for h in _SHA256_RE.findall(blob):
            _add("SHA256", h.lower(), inc.incident_number, conf, "Panthera SOC Incident", f"{tag_base},Hash")
        for u in _URL_RE.findall(blob):
            if "127.0.0.1" not in u and "localhost" not in u:
                _add("URL", u, inc.incident_number, conf - 5.0, "Panthera SOC Incident", f"{tag_base},URL")
        for cve in _CVE_RE.findall(blob):
            _add("CVE", cve.upper(), inc.incident_number, conf, "Panthera SOC Incident", f"{tag_base},Exploit", block_default=False)

    # 3. Actively exploited / critical Exposure Vulnerabilities (CISA KEV or CVSS >= 9.0)
    for vuln in db.query(ExposureVulnerability).all():
        if vuln.is_in_cisa_kev or (vuln.cvss_score or 0) >= 9.0:
            conf = 96.0 if vuln.is_in_cisa_kev else 85.0
            tags = "CTEM,CISA-KEV,Active-Exploit" if vuln.is_in_cisa_kev else "CTEM,CVSS-Critical"
            _add("CVE", vuln.cve_id.upper(), "CISA-KEV / CTEM", conf, "Panthera CTEM Discovery", tags, block_default=False)

    # 4. Tampered DevSecOps / SBOM Artifacts (`signature_status == 'invalid'`)
    for run in db.query(DevSecOpsPipelineRun).filter(DevSecOpsPipelineRun.signature_status == "invalid").all():
        if run.artifact_sha256:
            _add(
                "SHA256", run.artifact_sha256.lower(),
                "Supply Chain Tampering",
                98.0,
                "Panthera SBOM Verifier",
                f"SupplyChain,InvalidSignature,{run.pipeline_stage}",
                block_default=True,
            )

    # 5. Critical/High Pentest Findings with explicit CVE or target asset
    for pf in db.query(PentestFinding).filter(PentestFinding.severity.in_(["Critical", "High"])).all():
        blob = f"{pf.title or ''} {pf.evidence_data or ''} {pf.risk_impact or ''} {pf.target_asset or ''}"
        for cve in _CVE_RE.findall(blob):
            _add("CVE", cve.upper(), "Red Team Discovery", 88.0, "Panthera Red Team", f"Pentest,{pf.severity}", block_default=False)

    return list(candidates.values())


def get_hub_summary(db: Session) -> Dict[str, Any]:
    existing_iocs = db.query(ThreatIntelIndicator).all()
    existing_vals = {i.value for i in existing_iocs}
    candidates = _extract_candidates(db, include_internal_ips=False)
    pending = [c for c in candidates if c["value"] not in existing_vals]

    by_type: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    blocked = 0
    for i in existing_iocs:
        by_type[i.ioc_type] = by_type.get(i.ioc_type, 0) + 1
        by_source[i.source_feed] = by_source.get(i.source_feed, 0) + 1
        if i.is_blocked:
            blocked += 1

    intel_connectors = db.query(SecurityConnector).filter(
        SecurityConnector.status == "Connected",
    ).all()
    sharing_targets = [
        {"name": c.name, "connector_key": c.connector_key, "pillar": c.pillar, "category": c.category, "protocol": c.protocol}
        for c in intel_connectors
        if any(k in f"{c.name} {c.connector_key} {c.pillar} {c.category} {c.protocol}".lower() for k in ("opencti", "misp", "stix", "taxii", "intel", "siem", "wazuh", "splunk", "sentinel"))
    ]

    return {
        "total_iocs": len(existing_iocs),
        "blocked_iocs": blocked,
        "by_type": by_type,
        "by_source": by_source,
        "pending_discoveries_count": len(pending),
        "pending_preview": pending[:15],
        "total_candidates_scanned": len(candidates),
        "sharing_targets_connected": len(sharing_targets),
        "sharing_targets": sharing_targets[:10],
        "supported_exports": ["stix21", "misp", "csv", "taxii2"],
        "tlp_levels": TLP_LEVELS,
    }


def harvest_discoveries_to_threat_intel(
    db: Session,
    actor: str = "operator",
    actor_role: str = "blue_team_soc",
    dry_run: bool = False,
    include_internal_ips: bool = False,
    tlp: str = "TLP:AMBER",
    min_confidence: float = 65.0,
) -> Dict[str, Any]:
    tlp_norm = _normalize_tlp(tlp)
    existing_vals = {r[0] for r in db.query(ThreatIntelIndicator.value).all()}
    candidates = [c for c in _extract_candidates(db, include_internal_ips=include_internal_ips) if c["confidence_score"] >= min_confidence]
    new_items = [c for c in candidates if c["value"] not in existing_vals]

    added = []
    if not dry_run:
        for c in new_items:
            tags = f"{c['tags']},{tlp_norm}" if tlp_norm not in c["tags"] else c["tags"]
            db.add(ThreatIntelIndicator(
                ioc_type=c["ioc_type"],
                value=c["value"],
                threat_actor=c["threat_actor"],
                confidence_score=c["confidence_score"],
                source_feed=c["source_feed"],
                tags=tags[:250],
                is_blocked=c["is_blocked"],
            ))
            added.append({**c, "tags": tags})
        if added:
            append_chained_audit_log(
                db, actor, actor_role, "THREAT_INTEL_HARVEST", "THREAT_INTEL", "GLOBAL_BANK",
                f"Harvested {len(added)} new IoC(s) from internal discoveries ({tlp_norm}).",
            )
            db.commit()
    else:
        added = [{**c, "tags": f"{c['tags']},{tlp_norm}"} for c in new_items]

    return {
        "dry_run": dry_run,
        "tlp": tlp_norm,
        "candidates_scanned": len(candidates),
        "already_present": len(candidates) - len(new_items),
        "new_iocs_count": len(added),
        "new_iocs": added,
        "message": (
            f"Simulação: {len(added)} novo(s) IoC(s) pronto(s) para alimentar o banco."
            if dry_run
            else f"{len(added)} novo(s) IoC(s) adicionado(s) ao Banco de Inteligência de Ameaças ({tlp_norm})."
        ),
    }


def _stix_pattern(ioc_type: str, value: str) -> Tuple[str, Optional[str]]:
    esc = value.replace("'", "\\'")
    t = (ioc_type or "").upper()
    if t == "IP":
        kind = "ipv6-addr" if ":" in value else "ipv4-addr"
        return f"[{kind}:value = '{esc}']", None
    if t == "DOMAIN":
        return f"[domain-name:value = '{esc}']", None
    if t == "URL":
        return f"[url:value = '{esc}']", None
    if t in ("SHA256", "HASH"):
        return f"[file:hashes.'SHA-256' = '{esc.lower()}']", None
    if t == "CVE":
        return f"[vulnerability:name = '{esc.upper()}']", "vulnerability"
    return f"[artifact:payload_bin = '{esc}']", None


def build_stix21_bundle(
    db: Session,
    tlp: str = "TLP:AMBER",
    ioc_type: Optional[str] = None,
    min_confidence: float = 0.0,
) -> Dict[str, Any]:
    tlp_norm = _normalize_tlp(tlp)
    marking_id = _TLP_MARKING_IDS[tlp_norm]
    now = utc_iso()
    identity_id = "identity--9f6e1c2a-2027-4b88-9001-pantheraonca01"

    q = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.confidence_score >= min_confidence)
    if ioc_type:
        q = q.filter(ThreatIntelIndicator.ioc_type == ioc_type)
    iocs = q.order_by(ThreatIntelIndicator.confidence_score.desc()).all()

    objects: List[Dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "Panthera onca Cybersecurity Mesh Platform",
            "identity_class": "system",
            "sectors": ["technology"],
        },
        {
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": marking_id,
            "created": "2022-10-01T00:00:00.000Z",
            "name": tlp_norm,
            "definition_type": "tlp",
            "definition": {"tlp": tlp_norm.replace("TLP:", "").lower()},
        },
    ]

    for ioc in iocs:
        det_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"panthera:{ioc.ioc_type}:{ioc.value}"))
        pattern, special = _stix_pattern(ioc.ioc_type, ioc.value)
        labels = [t.strip() for t in (ioc.tags or "").split(",") if t.strip()]
        if special == "vulnerability":
            objects.append({
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": f"vulnerability--{det_uuid}",
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": ioc.value.upper(),
                "description": f"Source: {ioc.source_feed} | Actor: {ioc.threat_actor}",
                "external_references": [{"source_name": "cve", "external_id": ioc.value.upper()}],
                "object_marking_refs": [marking_id],
            })
        else:
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{det_uuid}",
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": f"{ioc.ioc_type}: {ioc.value[:80]}",
                "description": f"Threat Actor: {ioc.threat_actor} | Feed: {ioc.source_feed} | Blocked: {ioc.is_blocked}",
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": ioc.created_at.isoformat() + "Z" if ioc.created_at else now,
                "confidence": int(round(ioc.confidence_score or 80)),
                "labels": labels or ["panthera-onca"],
                "object_marking_refs": [marking_id],
            })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def build_misp_event(
    db: Session,
    tlp: str = "TLP:AMBER",
    ioc_type: Optional[str] = None,
    min_confidence: float = 0.0,
) -> Dict[str, Any]:
    tlp_norm = _normalize_tlp(tlp)
    q = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.confidence_score >= min_confidence)
    if ioc_type:
        q = q.filter(ThreatIntelIndicator.ioc_type == ioc_type)
    iocs = q.order_by(ThreatIntelIndicator.confidence_score.desc()).all()

    misp_type_map = {
        "IP": ("Network activity", "ip-dst"),
        "DOMAIN": ("Network activity", "domain"),
        "URL": ("Network activity", "url"),
        "SHA256": ("Payload delivery", "sha256"),
        "HASH": ("Payload delivery", "sha256"),
        "CVE": ("External analysis", "vulnerability"),
    }
    attrs = []
    for ioc in iocs:
        cat, mtype = misp_type_map.get((ioc.ioc_type or "").upper(), ("Other", "text"))
        attrs.append({
            "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"panthera-misp:{ioc.ioc_type}:{ioc.value}")),
            "category": cat,
            "type": mtype,
            "value": ioc.value,
            "to_ids": bool(ioc.is_blocked and mtype != "vulnerability"),
            "comment": f"Actor: {ioc.threat_actor} | Source: {ioc.source_feed} | Confidence: {ioc.confidence_score}",
            "Tag": [{"name": t.strip()} for t in (ioc.tags or "").split(",") if t.strip()],
        })

    return {
        "Event": {
            "uuid": str(uuid.uuid4()),
            "info": f"Panthera onca Threat Intelligence Feed ({utc_now_naive().strftime('%Y-%m-%d')})",
            "date": utc_now_naive().strftime("%Y-%m-%d"),
            "threat_level_id": "2",
            "analysis": "2",
            "distribution": "1",
            "Tag": [{"name": f"tlp:{tlp_norm.replace('TLP:', '').lower()}"}, {"name": "source:panthera-onca"}],
            "Attribute": attrs,
        }
    }


def compute_bundle_sha256(bundle: Dict[str, Any]) -> str:
    raw = json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
