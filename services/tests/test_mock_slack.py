from fastapi.testclient import TestClient

from mock_slack.app import app


def test_mock_slack_fail_then_ok():
    c = TestClient(app)
    c.post("/control/reset")
    c.post("/control/fail", params={"n": 2})
    assert c.post("/hooks/demo", json={"text": "a"}).status_code == 500
    assert c.post("/hooks/demo", json={"text": "a"}).status_code == 500
    assert c.post("/hooks/demo", json={"text": "a"}).status_code == 200
    m = c.get("/messages").json()
    assert m["count"] == 1 and m["failures_served"] == 2
