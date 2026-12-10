import io
import json
from subprocess import CompletedProcess

import pytest
from fastapi.testclient import TestClient

from src import main


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_FILE", tmp_path / "lookups.sqlite")
    with TestClient(main.app) as client:
        yield client


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert response.json()["records"] == 0


def test_health_counts_records_without_fetching_payloads(client, monkeypatch):
    main.save_record("lookup", "example.com", "{}")
    monkeypatch.setattr(main, "rows", list)
    assert client.get("/api/health").json()["records"] == 1


def test_lookup(client, monkeypatch):
    monkeypatch.setattr(main, "rdap_lookup", lambda domain: {})
    monkeypatch.setattr(main, "dns_records", lambda domain: {})

    data = client.post("/api/lookup", json={"domain": "example.com"}).json()
    assert data["domain"] == "example.com"
    assert "dns" in data
    history = client.get("/api/history").json()["lookups"]
    assert len(history) == 1
    assert history[0]["domain"] == "example.com"


def test_lookup_normalizes_domain(client, monkeypatch):
    monkeypatch.setattr(main, "rdap_lookup", lambda domain: {})
    monkeypatch.setattr(main, "dns_records", lambda domain: {})

    response = client.post("/api/lookup", json={"domain": "EXAMPLE.COM."})

    assert response.status_code == 200
    assert response.json()["domain"] == "example.com"


@pytest.mark.parametrize(
    "events",
    [[], [{"eventAction": "registration", "eventDate": "2026-01-01T00:00:00Z"}]],
)
def test_rdap_uses_registrar_entity_instead_of_event(monkeypatch, events):
    data = {
        "events": events,
        "entities": [
            {
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Site Owner"]]],
            },
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
            },
        ],
    }
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *args, **kwargs: io.BytesIO(json.dumps(data).encode()),
    )

    result = main.rdap_lookup("example.com")
    assert result["registrar"] == "Example Registrar"
    assert result["creation_date"] == ("2026-01-01" if events else "N/A")


def test_lookup_rejects_command_option_as_domain(client):
    response = client.post("/api/lookup", json={"domain": "-type=any"})

    assert response.status_code == 422


def test_dns_reads_a_answers_and_excludes_resolver_address(monkeypatch):
    def fake_lookup(command, **kwargs):
        output = ""
        if command[1] == "-type=A":
            output = (
                "Server: resolver.example\nAddress: 192.0.2.53#53\n\n"
                "Non-authoritative answer:\nName: example.com\n"
                "Address: 192.0.2.30\nAddress: 192.0.2.40\n"
            )
        return CompletedProcess(command, 0, stdout=output)

    monkeypatch.setattr("subprocess.run", fake_lookup)
    assert main.dns_records("example.com")["a"] == ["192.0.2.30", "192.0.2.40"]


def test_lookup_rejects_path_in_domain(client):
    response = client.post(
        "/api/lookup", json={"domain": "example.com/../../etc/passwd"}
    )

    assert response.status_code == 422


def test_no_wildcard_cors(client):
    """No CORS middleware: responses must not carry permissive CORS headers."""
    r = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers
