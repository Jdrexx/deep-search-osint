from fastapi.testclient import TestClient
from src.main import app


def _clean_db():
    from src.main import _connect

    with _connect() as conn:
        conn.execute("delete from records")


def test_health():
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["ok"] is True


def test_lookup(monkeypatch):
    _clean_db()
    monkeypatch.setattr("src.main.rdap_lookup", lambda domain: {})
    monkeypatch.setattr("src.main.dns_records", lambda domain: {})

    with TestClient(app) as client:
        data = client.post("/api/lookup", json={"domain": "example.com"}).json()
    assert data["domain"] == "example.com"
    assert "dns" in data


def test_lookup_normalizes_domain(monkeypatch):
    _clean_db()
    monkeypatch.setattr("src.main.rdap_lookup", lambda domain: {})
    monkeypatch.setattr("src.main.dns_records", lambda domain: {})

    with TestClient(app) as client:
        response = client.post("/api/lookup", json={"domain": "EXAMPLE.COM."})

    assert response.status_code == 200
    assert response.json()["domain"] == "example.com"


def test_lookup_rejects_command_option_as_domain():
    with TestClient(app) as client:
        response = client.post("/api/lookup", json={"domain": "-type=any"})

    assert response.status_code == 422


def test_lookup_rejects_path_in_domain():
    with TestClient(app) as client:
        response = client.post(
            "/api/lookup", json={"domain": "example.com/../../etc/passwd"}
        )

    assert response.status_code == 422


def test_no_wildcard_cors():
    """No CORS middleware: responses must not carry permissive CORS headers."""
    with TestClient(app) as client:
        r = client.get("/api/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in r.headers