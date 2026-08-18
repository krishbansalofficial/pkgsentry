"""API auth and validation (needs postgres via DATABASE_URL; skipped otherwise)."""

import pytest

pytestmark = pytest.mark.db


@pytest.fixture(scope="module")
def client():
    try:
        from pkgsentry_core import db

        db.migrate()
    except Exception as e:
        pytest.skip(f"postgres unavailable: {e}")
    from fastapi.testclient import TestClient

    from pkgsentry_api.main import app

    return TestClient(app)


AUTH = {"Authorization": "Bearer dev-internal-token", "X-User": "tester"}
ADMIN = {"Authorization": "Bearer dev-internal-token", "X-User": "krishbansalofficial"}


def test_health(client):
    assert client.get("/health").json()["ok"] is True


def test_feed_validates_params(client):
    assert client.get("/api/feed?min_score=2").status_code == 422
    assert client.get("/api/feed?ecosystem=maven").status_code == 422
    assert isinstance(client.get("/api/feed?limit=5").json(), list)


def test_user_endpoints_need_service_token(client):
    assert client.get("/api/watchlists").status_code == 401
    assert (
        client.get("/api/watchlists", headers={"Authorization": "Bearer wrong", "X-User": "x"}).status_code
        == 401
    )
    assert client.get("/api/watchlists", headers=AUTH).status_code == 200


def test_admin_only(client):
    assert client.get("/api/review-queue", headers=AUTH).status_code == 403
    assert client.get("/api/review-queue", headers=ADMIN).status_code == 200


def test_watchlist_roundtrip_and_name_validation(client):
    assert (
        client.post("/api/watchlists", json={"ecosystem": "npm", "name": "../etc"}, headers=AUTH).status_code
        == 422
    )
    r = client.post("/api/watchlists", json={"ecosystem": "npm", "name": "left-pad"}, headers=AUTH)
    assert r.status_code == 201
    wid = r.json()["id"]
    assert any(w["id"] == wid for w in client.get("/api/watchlists", headers=AUTH).json())
    assert client.delete(f"/api/watchlists/{wid}", headers=AUTH).status_code == 204


def test_reports_only_for_confirmed(client):
    assert client.get("/api/reports/999999999", headers=ADMIN).status_code == 404


def test_report_drafts_are_valid_json():
    import json

    from pkgsentry_api.reports import drafts

    d = drafts(
        {"ecosystem": "npm", "name": "evil", "version": "1.0.0", "score": 0.99, "model_version": "m"},
        [{"text": 'steals "tokens"'}],
        [{"file": "i.js", "line": 1, "category": "network", "text": "x"}],
        "https://p/x",
    )
    osv = json.loads(d["ossf"]["body"])
    assert osv["affected"][0]["package"]["name"] == "evil" and "tokens" in osv["details"]
