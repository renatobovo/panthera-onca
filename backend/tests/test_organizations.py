import uuid

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.core.rbac import ROLE_PERMISSIONS, UserRole
from app.core.security import create_access_token
from app.main import app
from app.models.grc import GRCControl, GRCRisk
from app.models.platform_pillars import CTEMAsset


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _auth_header(username: str, role: UserRole):
    token = create_access_token(
        subject=f"{username}@panthera.sec",
        username=username,
        role=role.value,
        permissions=ROLE_PERMISSIONS[role],
    )
    return {"Authorization": f"Bearer {token}"}


def test_seeded_portfolio_and_sector_catalog(client):
    cat_res = client.get("/api/v1/organizations/sectors")
    assert cat_res.status_code == 200
    cat_data = cat_res.json()
    assert cat_data["total_categories"] == 6
    assert cat_data["total_sectors"] == 12
    sector_keys = {s["sector_key"] for s in cat_data["sectors"]}
    assert {"finance", "healthcare", "industrial", "government", "nonprofit", "university", "school", "defense_aerospace"}.issubset(sector_keys)

    port_res = client.get("/api/v1/organizations/portfolio/summary")
    assert port_res.status_code == 200
    port = port_res.json()
    assert port["total_organizations"] >= 12
    assert port["categories_covered"] == 6
    assert port["by_category"]["corporate"]["count"] >= 2
    assert port["by_category"]["government"]["count"] >= 1
    assert port["by_category"]["nonprofit"]["count"] >= 1
    assert port["by_category"]["university"]["count"] >= 1
    assert port["by_category"]["school"]["count"] >= 1

    schools = client.get("/api/v1/organizations/?entity_category=school").json()
    assert len(schools) >= 1
    assert all(o["entity_category"] == "school" for o in schools)


def test_full_eight_domain_operations_center(client):
    res = client.get("/api/v1/organizations/operations-center?org_code=ORG-GOV-03")
    assert res.status_code == 200
    data = res.json()
    assert data["active_organization"]["org_code"] == "ORG-GOV-03"
    assert len(data["domains"]) == 8
    domain_keys = {d["key"] for d in data["domains"]}
    assert {
        "soc_xdr",
        "ctem_red",
        "identity_itdr",
        "sase_devsecops",
        "grc_sod",
        "agents_itsm",
        "resilience_vault",
        "academy_culture",
    } == domain_keys
    assert "overall_operations_score" in data
    assert data["audit_chain_valid"] is True


def test_create_specialize_idempotent_adoption_and_cleanup(client):
    code = f"ORG-TST-{uuid.uuid4().hex[:6].upper()}"
    admin_hdr = _auth_header("admin", UserRole.ADMIN)

    try:
        create_res = client.post(
            "/api/v1/organizations/",
            headers=admin_hdr,
            json={
                "org_code": code,
                "name": "Escola Municipal Teste",
                "entity_category": "school",
                "sector_key": "school",
                "endpoints_count": 120,
                "users_count": 450,
                "auto_apply_specialization": True,
            },
        )
        assert create_res.status_code == 201
        created = create_res.json()
        assert created["organization"]["org_code"] == code
        spec = created["specialization"]
        assert spec["controls_created"] == 3
        assert spec["risks_created"] == 1
        assert spec["ctem_assets_created"] == 1

        # Re-applying specialization is idempotent
        again = client.post(f"/api/v1/organizations/{code}/apply-specialization", headers=admin_hdr)
        assert again.status_code == 200
        assert again.json()["already_provisioned"] is True

        # 90-day adoption plan tailored for K-12 schools
        plan = client.get(f"/api/v1/organizations/{code}/adoption-plan")
        assert plan.status_code == 200
        pdata = plan.json()
        assert len(pdata["roadmap_90_days"]) == 3
        assert any("LGPD Art. 14" in f for f in pdata["frameworks"])

        # Update org
        upd = client.put(f"/api/v1/organizations/{code}", headers=admin_hdr, json={"adoption_status": "Operational", "posture_score": 84.5})
        assert upd.status_code == 200
        assert upd.json()["adoption_status"] == "Operational"
        assert upd.json()["posture_score"] == 84.5

        # Delete org
        dres = client.delete(f"/api/v1/organizations/{code}", headers=admin_hdr)
        assert dres.status_code == 200
        assert dres.json()["deleted_org_code"] == code
    finally:
        db = SessionLocal()
        try:
            db.query(GRCControl).filter(GRCControl.control_id.like(f"{code}-%")).delete(synchronize_session=False)
            db.query(GRCRisk).filter(GRCRisk.risk_code.like(f"{code}-%")).delete(synchronize_session=False)
            db.query(CTEMAsset).filter(CTEMAsset.asset_code.like(f"{code}-%")).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()


def test_rbac_auditor_read_only_and_exports_and_copilot(client):
    aud_hdr = _auth_header("auditor_test", UserRole.GRC_AUDITOR)
    deny = client.post(
        "/api/v1/organizations/",
        headers=aud_hdr,
        json={"org_code": "ORG-DENY-1", "name": "Blocked Corp", "entity_category": "corporate", "sector_key": "finance"},
    )
    assert deny.status_code == 403

    # Reports center includes organizations in CSV, JSON, HTML
    for fmt in ("csv", "json", "html"):
        r = client.get(f"/api/v1/reports/export/organizations?format={fmt}")
        assert r.status_code == 200

    # Copilot routes portfolio questions to orgs tab
    bot = client.post("/api/v1/chatbot/message", json={"message": "Mostre o portfólio de empresas, governo e escolas", "language": "pt-BR"})
    assert bot.status_code == 200
    assert bot.json()["intent"] == "portfolio_summary"
    assert bot.json()["navigate_tab"] == "orgs"
