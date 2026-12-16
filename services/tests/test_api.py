import json

from fastapi.testclient import TestClient

from collector.api import create_app
from conftest import load_fixture


def _client(settings):
    return TestClient(create_app(settings, start_tailer=False))


def test_healthz_ok(db, settings):
    with _client(settings) as c:
        r = c.get("/healthz")
    assert r.status_code == 200 and r.json()["db"] == "ok"


def test_ingest_created_then_duplicate_then_merged(db, settings):
    body = load_fixture("falco_webhook.json")
    with _client(settings) as c:
        assert c.post("/v1/ingest/falco", json=body).json()["result"] == "created"
        assert c.post("/v1/ingest/falco", json=body).json()["result"] == "duplicate"   # 같은 uuid
        body2 = {**body, "uuid": "another-uuid-0001", "time": "2026-12-16T03:04:30Z"}
        assert c.post("/v1/ingest/falco", json=body2).json()["result"] == "merged"     # 같은 5분 버킷
    row = db.execute("select count(*) n, max(occurrence_count) oc from events").fetchone()
    assert row["n"] == 1 and row["oc"] == 2


def test_ingest_invalid_goes_to_dead_letter(db, settings):
    with _client(settings) as c:
        r1 = c.post("/v1/ingest/falco", content=b"{not json", headers={"content-type": "application/json"})
        r2 = c.post("/v1/ingest/falco", json={"output": "x"})
        r3 = c.post("/v1/ingest/falco", json={**load_fixture("falco_webhook.json"), "priority": "Bogus"})
    assert (r1.status_code, r2.status_code, r3.status_code) == (422, 422, 422)
    rows = db.execute("select stage, reason, payload_hash, payload_size from dead_letter order by id").fetchall()
    assert [r["stage"] for r in rows] == ["falco-ingest", "falco-ingest", "falco-normalize"]
    assert all(r["payload_hash"].startswith("sha256:") for r in rows)
    assert db.execute("select count(*) n from events").fetchone()["n"] == 0


def test_ingest_body_limit(db, settings):
    with _client(settings) as c:
        r = c.post("/v1/ingest/falco", content=b"{" + b" " * (70 * 1024) + b"}",
                   headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_tenant_scoped_stats(db, settings):
    with _client(settings) as c:
        c.post("/v1/ingest/falco", json=load_fixture("falco_webhook.json"))
        stats = c.get("/v1/stats").json()
        events = c.get("/v1/events").json()["events"]
    assert stats["events"] == [{"source": "falco", "severity": "high", "events": 1, "occurrences": 1}]
    assert len(events) == 1 and "output" not in json.dumps(events)
