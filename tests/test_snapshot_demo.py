from fastapi.testclient import TestClient
from pytest import fixture

from src import main


@fixture
def client(monkeypatch, tmp_path):
    def unexpected_lookup(*args, **kwargs):
        raise AssertionError("The snapshot demo must not perform live lookups")

    monkeypatch.setattr(main, "DB_FILE", tmp_path / "demo.sqlite")
    monkeypatch.setattr(main, "rdap_lookup", unexpected_lookup)
    monkeypatch.setattr(main, "dns_records", unexpected_lookup)
    with TestClient(main.app) as client:
        yield client


def test_comparison_has_migration_changes_and_two_sources(client):
    response = client.get(
        "/api/demo/snapshots/compare",
        params={"before": "baseline", "after": "migration"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["domain"] == "northwind.example"
    assert data["counts"] == {"added": 1, "removed": 1, "changed": 2, "unchanged": 1}
    assert data["before"]["captured_at"] == "2026-12-01T09:00:00Z"
    assert data["after"]["captured_at"] == "2026-12-02T14:00:00Z"
    assert "fixture" in data["before"]["source"].lower()
    assert "fixture" in data["after"]["source"].lower()
    address = next(change for change in data["changes"] if change["record_type"] == "A")
    assert address["before"] == ["192.0.2.10"]
    assert address["after"] == ["192.0.2.20", "192.0.2.21"]
    assert client.get("/api/health").json()["records"] == 0


def test_comparison_is_ordered_and_accepts_equal_snapshots(client):
    reverse = client.get(
        "/api/demo/snapshots/compare",
        params={"before": "migration", "after": "baseline"},
    ).json()
    assert (
        next(row for row in reverse["changes"] if row["status"] == "added")["owner"]
        == "_old.northwind.example"
    )
    same = client.get(
        "/api/demo/snapshots/compare",
        params={"before": "migration", "after": "migration"},
    ).json()
    assert same["counts"] == {"added": 0, "removed": 0, "changed": 0, "unchanged": 4}
    follow_up = client.get(
        "/api/demo/snapshots/compare",
        params={"before": "migration", "after": "follow-up"},
    ).json()
    assert follow_up["counts"] == {
        "added": 0,
        "removed": 0,
        "changed": 1,
        "unchanged": 3,
    }


def test_snapshot_picker_and_invalid_snapshot(client):
    assert "/demo/snapshots" in client.get("/").text
    page = client.get("/demo/snapshots?before=baseline&after=migration")
    assert page.status_code == 200
    assert "Compare snapshots" in page.text
    assert 'name="before"' in page.text
    assert 'name="after"' in page.text
    assert 'aria-label="DNS record differences"' in page.text
    assert "192.0.2.21" in page.text
    assert "2026-12-02T14:00:00Z" in page.text
    assert client.get("/api/demo/snapshots/compare?after=unknown").status_code == 422
