"""Regulatory Monitoring & Multi-Format Collector (Official Feeds, RSS/Atom XML, JSON & Air-Gap Packs)."""

import re
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.core.validators import validate_http_url
from app.models.regulatory import (
    RegulatoryAlert,
    RegulatoryBaseline,
    RegulatorySyncRun,
    RegulatoryWatchlistSource,
)
from app.services.sod_service import append_chained_audit_log

MAX_FEED_BYTES = 2 * 1024 * 1024  # 2 MB cap

SEED_WATCHLIST_SOURCES: List[Dict[str, Any]] = [
    {
        "source_code": "SRC-BR-ANPD",
        "name": "ANPD — Resoluções & Notas Técnicas LGPD",
        "authority": "ANPD (Brasil)",
        "region": "BR",
        "sectors_csv": "all",
        "source_type": "official_api",
        "feed_url": "https://www.gov.br/anpd/pt-br/assuntos/noticias",
        "poll_interval_hours": 24,
    },
    {
        "source_code": "SRC-BR-BACEN",
        "name": "BACEN — Normativos CMN / BCB Cibersegurança",
        "authority": "Banco Central do Brasil",
        "region": "BR",
        "sectors_csv": "finance",
        "source_type": "official_api",
        "feed_url": "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo",
        "poll_interval_hours": 24,
    },
    {
        "source_code": "SRC-US-NIST",
        "name": "NIST CSRC — Publications & SP 800-171 / CSF RSS",
        "authority": "NIST (EUA)",
        "region": "US",
        "sectors_csv": "all",
        "source_type": "official_rss",
        "feed_url": "https://csrc.nist.gov/csrc/media/feeds/publications.xml",
        "poll_interval_hours": 12,
    },
    {
        "source_code": "SRC-US-CISA",
        "name": "CISA — Cybersecurity Advisories RSS",
        "authority": "CISA (EUA)",
        "region": "US",
        "sectors_csv": "all",
        "source_type": "official_rss",
        "feed_url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "poll_interval_hours": 6,
    },
    {
        "source_code": "SRC-US-CMMC",
        "name": "DoD CIO — CMMC 2.0 / DFARS 7012 Updates",
        "authority": "U.S. Department of Defense",
        "region": "US",
        "sectors_csv": "defense_aerospace",
        "source_type": "official_api",
        "feed_url": "https://dodcio.defense.gov/CMMC/",
        "poll_interval_hours": 24,
    },
    {
        "source_code": "SRC-EU-ENISA",
        "name": "ENISA — NIS2, CRA & Threat Landscape RSS",
        "authority": "ENISA (União Europeia)",
        "region": "EU",
        "sectors_csv": "finance,healthcare,industrial,telecom,technology,defense_aerospace",
        "source_type": "official_rss",
        "feed_url": "https://www.enisa.europa.eu/news/RSS",
        "poll_interval_hours": 12,
    },
    {
        "source_code": "SRC-EU-EBA",
        "name": "EBA / ESAs — DORA Operational Resilience",
        "authority": "EBA / EIOPA / ESMA (UE)",
        "region": "EU",
        "sectors_csv": "finance,technology",
        "source_type": "official_rss",
        "feed_url": "https://www.eba.europa.eu/news-press/news/rss",
        "poll_interval_hours": 24,
    },
    {
        "source_code": "SRC-UK-NCSC",
        "name": "UK NCSC — CAF & Advisories Feed",
        "authority": "NCSC (Reino Unido)",
        "region": "UK",
        "sectors_csv": "government,telecom,industrial,finance,defense_aerospace",
        "source_type": "official_rss",
        "feed_url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        "poll_interval_hours": 12,
    },
    {
        "source_code": "SRC-IN-CERT",
        "name": "CERT-In / DPDP Act — Directions & Bulletins",
        "authority": "CERT-In (Índia / APAC)",
        "region": "APAC",
        "sectors_csv": "technology,finance,telecom,healthcare,industrial",
        "source_type": "official_api",
        "feed_url": "https://www.cert-in.org.in/",
        "poll_interval_hours": 12,
    },
    {
        "source_code": "SRC-GLB-AIRGAP",
        "name": "Caixa de Entrada Offline (Air-Gap JSON / XML)",
        "authority": "Operador / Jurídico / CISO",
        "region": "GLOBAL",
        "sectors_csv": "all",
        "source_type": "airgap_drop",
        "feed_url": None,
        "poll_interval_hours": 0,
    },
]

_HIGH_IMPACT_RE = re.compile(
    r"(final\s+rule|mandatory|obrigat|resolu[cç]|diretiva|directive|deadline|prazo|penalty|multa|"
    r"72\s*h|24\s*h|6\s*h|3\s*dias|cmmc|nis2|dora|lgpd|gdpr|itar|dfars|do-326|pci-dss|fips\s*20[345]|cra)",
    re.IGNORECASE,
)
_SLA_RE = re.compile(r"(\b(?:1|2|4|6|12|24|48|72)\s*(?:h|horas|hours)\b|\b(?:3|4)\s*(?:dias\s*[uú]teis|business\s*days)\b)", re.IGNORECASE)


def seed_watchlist_sources(db: Session) -> None:
    created = False
    for row in SEED_WATCHLIST_SOURCES:
        if not db.query(RegulatoryWatchlistSource).filter(RegulatoryWatchlistSource.source_code == row["source_code"]).first():
            db.add(RegulatoryWatchlistSource(**row))
            created = True
    if created:
        db.commit()


def _classify_bulletin(title: str, summary: str, default_region: str, default_sectors: str) -> Tuple[str, str, str, Optional[str]]:
    blob = f"{title} {summary}".lower()
    region = default_region
    if region == "GLOBAL":
        if any(k in blob for k in ("anpd", "lgpd", "bacen", "anatel", "ppsi", "brasil")):
            region = "BR"
        elif any(k in blob for k in ("cmmc", "nist", "dfars", "itar", "sec ", "hipaa", "cisa")):
            region = "US"
        elif any(k in blob for k in ("nis2", "dora", "gdpr", "enisa", "ai act", "cra")):
            region = "EU"
        elif any(k in blob for k in ("ncsc", "uk gdpr", "ico ")):
            region = "UK"
        elif any(k in blob for k in ("cert-in", "dpdp", "mas trm", "essential eight")):
            region = "APAC"

    tier = "regulated_critical"
    if any(k in blob for k in ("cmmc", "itar", "dfars", "do-326", "classified", "cui", "ppsi", "defense", "defesa")):
        tier = "sovereign_defense"
    elif any(k in blob for k in ("cis ig1", "k-12", "school", "nonprofit", "basic hygiene")):
        tier = "standard"

    impact = "Critical" if _HIGH_IMPACT_RE.search(blob) and tier == "sovereign_defense" else ("High" if _HIGH_IMPACT_RE.search(blob) else "Medium")
    m_sla = _SLA_RE.search(f"{title} {summary}")
    sla = m_sla.group(1) if m_sla else None
    return region, tier, impact, sla


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def parse_regulatory_xml(xml_text: str, source_region: str = "GLOBAL", source_sectors: str = "all") -> List[Dict[str, Any]]:
    """Safely parse RSS 2.0 or Atom XML regulatory bulletins (blocks XXE / DOCTYPE entities)."""
    low = (xml_text or "").lower()
    if "<!doctype" in low or "<!entity" in low:
        raise ValueError("XML rejeitado por segurança: declarações DOCTYPE/ENTITY não são permitidas (proteção XXE).")
    try:
        # DOCTYPE/ENTITY declarations explicitly rejected above against XXE
        root = ET.fromstring(xml_text.strip())  # noqa: S314  # nosec B314
    except ET.ParseError as exc:
        raise ValueError(f"XML inválido: {exc}") from exc

    items: List[Dict[str, Any]] = []
    for elem in root.iter():
        t = _strip_ns(elem.tag)
        if t not in ("item", "entry"):
            continue
        title = summary = link = pub_date = ""
        for ch in elem:
            ct = _strip_ns(ch.tag)
            txt = (ch.text or "").strip()
            if ct == "title" and not title:
                title = txt
            elif ct in ("description", "summary", "content") and not summary:
                summary = re.sub(r"<[^>]+>", " ", txt)[:600].strip()
            elif ct == "link" and not link:
                link = txt or (ch.attrib.get("href") or "")
            elif ct in ("pubdate", "updated", "published") and not pub_date:
                pub_date = txt[:30]
        if not title:
            continue
        region, tier, impact, sla = _classify_bulletin(title, summary, source_region, source_sectors)
        items.append({
            "title": title[:250],
            "summary": summary or title,
            "reference_url": link[:380] if link else None,
            "published_at": pub_date or utc_now_naive().strftime("%Y-%m-%d"),
            "region": region,
            "sectors_csv": source_sectors,
            "operational_tier": tier,
            "impact_level": impact,
            "detected_sla": sla,
        })
    return items[:50]


def record_regulatory_alert(
    db: Session,
    source_code: str,
    title: str,
    authority: str,
    region: str,
    sectors_csv: str,
    operational_tier: str,
    alert_type: str,
    impact_level: str,
    summary: str,
    baseline_code: Optional[str] = None,
    detected_version: Optional[str] = None,
    detected_sla: Optional[str] = None,
    reference_url: Optional[str] = None,
) -> Optional[RegulatoryAlert]:
    """Deduplicated RegulatoryAlert creation."""
    dup = db.query(RegulatoryAlert).filter(
        RegulatoryAlert.title == title[:255],
        RegulatoryAlert.source_code == source_code,
    ).first()
    if dup:
        return None
    alert = RegulatoryAlert(
        alert_code=f"RAL-{uuid.uuid4().hex[:6].upper()}",
        source_code=source_code,
        baseline_code=baseline_code,
        title=title[:255],
        authority=authority[:150],
        region=region,
        sectors_csv=sectors_csv[:230],
        operational_tier=operational_tier,
        detected_version=detected_version,
        detected_sla=detected_sla,
        impact_level=impact_level,
        alert_type=alert_type,
        reference_url=reference_url,
        summary=summary[:800],
        status="new",
    )
    db.add(alert)
    return alert


def ingest_xml_regulatory_feed(
    db: Session,
    source_label: str,
    xml_text: str,
    region: str,
    sectors_csv: str,
    actor: str,
    actor_role: str,
    source_code: str = "SRC-GLB-AIRGAP",
) -> Dict[str, Any]:
    parsed = parse_regulatory_xml(xml_text, source_region=region, source_sectors=sectors_csv)
    created_alerts = 0
    for item in parsed:
        al = record_regulatory_alert(
            db=db,
            source_code=source_code,
            title=item["title"],
            authority=source_label,
            region=item["region"],
            sectors_csv=item["sectors_csv"],
            operational_tier=item["operational_tier"],
            alert_type="rss_bulletin",
            impact_level=item["impact_level"],
            summary=item["summary"],
            detected_sla=item["detected_sla"],
            reference_url=item["reference_url"],
        )
        if al:
            created_alerts += 1

    sync_id = f"RSYNC-XML-{uuid.uuid4().hex[:5].upper()}"
    summary = f"Feed RSS/Atom '{source_label}': {len(parsed)} boletim(ns) lido(s), {created_alerts} novo(s) alerta(s) regulatório(s)."
    db.add(RegulatorySyncRun(
        sync_id=sync_id,
        sync_mode="xml_feed",
        source_label=source_label[:150],
        baselines_checked=len(parsed),
        baselines_added=created_alerts,
        baselines_updated=0,
        signature_status="xxe_checked",
        summary=summary,
        triggered_by=actor,
    ))
    append_chained_audit_log(db, actor, actor_role, "REGULATORY_XML_INGEST", "REGULATORY", sync_id, summary)
    db.commit()
    return {
        "sync_id": sync_id,
        "parsed_items": len(parsed),
        "alerts_created": created_alerts,
        "summary": summary,
    }


def poll_watchlist_source(
    db: Session,
    source: RegulatoryWatchlistSource,
    actor: str,
    actor_role: str,
) -> Dict[str, Any]:
    """Fetch an official external RSS/Atom/JSON source safely (SSRF guard, offline fallback)."""
    now = utc_now_naive()
    source.last_checked_at = now
    if source.source_type == "airgap_drop" or not source.feed_url:
        note = "Fonte air-gapped local — utilize upload/ingestão manual de pacote JSON ou RSS/Atom XML."
        source.last_status_note = note
        db.commit()
        return {"source_code": source.source_code, "status": "airgap_manual", "alerts_created": 0, "message": note}

    try:
        validate_http_url(source.feed_url, "feed_url", allow_private=False)
        req = urllib.request.Request(source.feed_url, headers={"User-Agent": "PantheraOnca-RegMonitor/2027.29"})  # noqa: S310
        # URL scheme & SSRF validated by validate_http_url above
        with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310  # nosec B310
            raw = resp.read(MAX_FEED_BYTES + 1)
            if len(raw) > MAX_FEED_BYTES:
                raise ValueError("Feed excede o limite de 2 MB.")
            text = raw.decode("utf-8", errors="ignore")
    except Exception as exc:
        source.status = "offline"
        note = f"Modo offline/air-gap ou fonte inacessível ({type(exc).__name__}). Use upload JSON/XML offline."
        source.last_status_note = note
        db.commit()
        return {"source_code": source.source_code, "status": "offline_skipped", "alerts_created": 0, "message": note}

    created_alerts = 0
    if text.lstrip().startswith("<"):
        try:
            items = parse_regulatory_xml(text, source_region=source.region, source_sectors=source.sectors_csv)
            for item in items[:20]:
                al = record_regulatory_alert(
                    db, source.source_code, item["title"], source.authority,
                    item["region"], item["sectors_csv"], item["operational_tier"],
                    "rss_bulletin", item["impact_level"], item["summary"],
                    detected_sla=item["detected_sla"], reference_url=item["reference_url"],
                )
                if al:
                    created_alerts += 1
            note = f"Coletados {len(items)} item(ns) RSS/Atom; +{created_alerts} novo(s) alerta(s)."
        except ValueError as exc:
            note = f"Resposta XML/HTML não estruturada ({exc})."
    else:
        note = f"Endpoint respondeu ({len(text)} bytes); use conector JSON estruturado para ingestão automática."

    source.status = "active"
    source.items_detected_total = (source.items_detected_total or 0) + created_alerts
    source.last_status_note = note
    append_chained_audit_log(db, actor, actor_role, "REGULATORY_SOURCE_POLL", "REGULATORY", source.source_code, note)
    db.commit()
    return {"source_code": source.source_code, "status": "polled", "alerts_created": created_alerts, "message": note}


def adopt_alert_as_baseline(db: Session, alert: RegulatoryAlert, actor: str, actor_role: str) -> RegulatoryBaseline:
    code = alert.baseline_code or f"{alert.region}-MON-{uuid.uuid4().hex[:5].upper()}"
    existing = db.query(RegulatoryBaseline).filter(RegulatoryBaseline.baseline_code == code).first()
    if existing:
        existing.previous_version = existing.baseline_version
        existing.baseline_version = alert.detected_version or f"{existing.baseline_version}+"
        existing.delta_summary = alert.summary
        existing.status = "Updated"
        existing.last_synced_at = utc_now_naive()
        target = existing
    else:
        target = RegulatoryBaseline(
            baseline_code=code,
            name=alert.title,
            authority=alert.authority,
            region=alert.region,
            countries_csv=alert.region,
            sectors_csv=alert.sectors_csv or "all",
            operational_tier=alert.operational_tier or "regulated_critical",
            baseline_version=alert.detected_version or "2026.1",
            effective_date=utc_now_naive().strftime("%Y-%m-%d"),
            incident_sla=alert.detected_sla or "A definir conforme norma",
            delta_summary=alert.summary,
            status="Active",
            impact_level=alert.impact_level or "High",
            source_reference=alert.reference_url,
            signature_status="monitored_adopted",
        )
        db.add(target)
    alert.status = "adopted"
    alert.baseline_code = code
    append_chained_audit_log(db, actor, actor_role, "REGULATORY_ALERT_ADOPT", "REGULATORY", code, f"Adopted alert {alert.alert_code} into baseline {code}.")
    db.commit()
    db.refresh(target)
    return target
