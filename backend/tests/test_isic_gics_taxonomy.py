import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_isic_rev4_sections_manufacturing_c_and_equivalences(client):
    res = client.get("/api/v1/taxonomy/isic-gics")
    assert res.status_code == 200
    d = res.json()
    assert d["total_sections"] == 21
    codes = [s["isic_code"] for s in d["sections"]]
    assert codes == [chr(c) for c in range(ord("A"), ord("U") + 1)]

    # Sovereign defense tier filters O, U, D
    sov = client.get("/api/v1/taxonomy/isic-gics?tier=sovereign_defense").json()
    sov_codes = {s["isic_code"] for s in sov["sections"]}
    assert {"D", "O", "U"}.issubset(sov_codes)

    # Search semiconductors
    semi = client.get("/api/v1/taxonomy/isic-gics?q=semicondutores").json()
    assert any(s["isic_code"] == "C" for s in semi["sections"])

    # Section C Manufacturing: exact 24 divisions (ISIC 10 to 33)
    mfg = client.get("/api/v1/taxonomy/manufacturing-c").json()
    assert mfg["total_divisions"] == 24
    divs = [x["division"] for x in mfg["divisions"]]
    assert divs == [str(n) for n in range(10, 34)]
    assert any(x["division"] == "30" and x["tier"] == "sovereign_defense" for x in mfg["divisions"])

    # Global standard equivalences
    eq = client.get("/api/v1/taxonomy/equivalences").json()
    names = " ".join(x["standard"] for x in eq["equivalences"])
    for req in ("ISIC Rev. 4", "CNAE", "NAICS", "NACE", "GICS", "ICB"):
        assert req in names

    # Sector profiles enriched with ISIC / GICS
    secs = client.get("/api/v1/organizations/sectors").json()
    assert secs["total_sectors"] == 12
    assert all("isic_codes" in s and "gics_sector" in s for s in secs["sectors"])

    # Organizations list also enriched with ISIC / GICS
    orgs = client.get("/api/v1/organizations/").json()
    assert len(orgs) >= 1
    assert all("isic_codes" in o and "gics_sector" in o for o in orgs)


def test_taxonomy_csv_spreadsheet_export(client):
    r_all = client.get("/api/v1/taxonomy/export/csv?scope=all")
    assert r_all.status_code == 200
    assert r_all.text.startswith("\ufeff")
    assert "Seção Econômica Global (ONU)" in r_all.text
    assert "DETALHAMENTO SEÇÃO C" in r_all.text
    assert "EQUIVALÊNCIA ENTRE PADRÕES MUNDIAIS" in r_all.text
    for std in ("CNAE", "NAICS", "NACE", "GICS", "ICB"):
        assert std in r_all.text
    assert "ISIC" in r_all.text and "GICS" in r_all.text
    assert "30" in r_all.text and "aeroespacial" in r_all.text.lower()

    r_mfg = client.get("/api/v1/taxonomy/export/csv?scope=manufacturing")
    assert r_mfg.status_code == 200
    assert len(r_mfg.text.strip().splitlines()) == 25  # 1 header + 24 divisions
