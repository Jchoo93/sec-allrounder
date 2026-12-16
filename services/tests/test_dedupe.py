from datetime import UTC, datetime, timedelta

from collector.models import FalcoPayload
from collector.normalize import falco_to_event
from conftest import load_fixture

NOW = datetime(2026, 12, 16, 3, 5, tzinfo=UTC)


def _ev(time_str):
    return falco_to_event(FalcoPayload(**{**load_fixture("falco_webhook.json"), "time": time_str}), "t1", NOW)


def test_same_bucket_same_key():
    a, b = _ev("2026-12-16T03:00:01Z"), _ev("2026-12-16T03:04:59Z")
    assert a.dedupe_key == b.dedupe_key
    assert a.id != b.id


def test_next_bucket_new_dedupe_same_group():
    a, b = _ev("2026-12-16T03:04:59Z"), _ev("2026-12-16T03:05:00Z")
    assert a.dedupe_key != b.dedupe_key
    assert a.group_key == b.group_key


def test_tenant_isolation_in_keys():
    p = FalcoPayload(**load_fixture("falco_webhook.json"))
    a, b = falco_to_event(p, "t1", NOW), falco_to_event(p, "t2", NOW)
    assert a.dedupe_key != b.dedupe_key and a.group_key != b.group_key


def test_bucket_is_five_minutes():
    base = datetime(2026, 12, 16, 3, 0, tzinfo=UTC)
    keys = {_ev((base + timedelta(seconds=s)).isoformat()).dedupe_key for s in range(0, 300, 37)}
    assert len(keys) == 1
