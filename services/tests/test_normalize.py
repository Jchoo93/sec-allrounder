from datetime import UTC, datetime

import pytest

from collector.models import FalcoPayload
from collector.normalize import falco_to_event, parse_ts, relayed_falco, wazuh_severity, wazuh_to_event
from conftest import load_fixture

NOW = datetime(2026, 12, 16, 3, 5, tzinfo=UTC)


def test_falco_golden():
    ev = falco_to_event(FalcoPayload(**load_fixture("falco_webhook.json")), "t1", NOW)
    assert ev.source == "falco" and ev.category == "runtime"
    assert ev.severity == "high" and ev.severity_raw == "Error"
    assert ev.occurred_at == datetime(2026, 12, 16, 3, 4, 5, 123456, tzinfo=UTC)
    assert ev.host.id == "host:demo-host"
    assert ev.resource.type == "file" and ev.resource.id == "/etc/shadow"
    assert ev.workspace.runtime == "docker" and ev.workspace.image == "alpine:3.21"
    assert ev.evidence.mitre == ["T1003"]
    # 원문 커맨드라인은 해시로만
    assert ev.actor.cmdline_ref.startswith("sha256:") and "shadow" not in ev.actor.cmdline_ref
    assert ev.dedupe_key.startswith("sha256:") and ev.group_key.startswith("sha256:")


@pytest.mark.parametrize("prio,sev", [("Emergency", "critical"), ("Critical", "critical"), ("Error", "high"),
                                      ("Warning", "medium"), ("Notice", "low"), ("Informational", "info"),
                                      ("Debug", "info")])
def test_falco_severity_map(prio, sev):
    p = FalcoPayload(**{**load_fixture("falco_webhook.json"), "priority": prio})
    assert falco_to_event(p, "t1", NOW).severity == sev


def test_falco_unknown_priority_raises():
    p = FalcoPayload(**{**load_fixture("falco_webhook.json"), "priority": "Bogus"})
    with pytest.raises(ValueError):
        falco_to_event(p, "t1", NOW)


@pytest.mark.parametrize("level,sev", [(0, "info"), (3, "low"), (5, "medium"), (7, "medium"), (8, "high"),
                                       (10, "high"), (12, "critical"), (15, "critical")])
def test_wazuh_severity_map(level, sev):
    assert wazuh_severity(level) == sev


def test_wazuh_golden_sshd():
    ev = wazuh_to_event(load_fixture("wazuh_sshd_alert.json"), "t1", NOW)
    assert ev.source == "wazuh" and ev.category == "host" and ev.severity == "high"
    assert ev.evidence.rule_id == "5712" and ev.evidence.mitre == ["T1110"]
    assert ev.resource.type == "account" and ev.resource.id == "demo"
    assert ev.host.id == "agent-000"
    assert ev.occurred_at.tzinfo is not None
    dumped = ev.model_dump_json()
    assert "192.0.2.10" not in dumped and "Failed password" not in dumped  # 원문·IP 미저장


def test_relayed_falco_detected():
    p = relayed_falco(load_fixture("wazuh_relayed_falco.json"))
    assert p is not None and p.uuid == "3b0e1f3c-6a2f-4d1e-9a51-0f1c2d3e4f50"
    assert p.output_fields["fd.name"] == "/etc/shadow"
    assert relayed_falco(load_fixture("wazuh_sshd_alert.json")) is None


def test_parse_ts_variants():
    assert parse_ts("2026-12-16T03:10:00.000+0000") == datetime(2026, 12, 16, 3, 10, tzinfo=UTC)
    assert parse_ts("2026-12-16T12:10:00+09:00") == datetime(2026, 12, 16, 3, 10, tzinfo=UTC)
    with pytest.raises(ValueError):
        parse_ts("2026-12-16T03:10:00")  # naive 금지


def test_payload_rejects_unknown_fields():
    with pytest.raises(Exception):
        FalcoPayload(**{**load_fixture("falco_webhook.json"), "evil": 1})
