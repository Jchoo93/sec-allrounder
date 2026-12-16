from datetime import UTC, datetime, timedelta

import httpx
import pytest

from collector.models import FalcoPayload
from collector.pipeline import ingest_falco
from conftest import load_fixture
from notifier import slack
from notifier.config import Settings as NSettings
from notifier.core import process_once


def _ns(**kw):
    base = dict(webhook_url="http://mock/hooks/x", min_severity="high", window_s=60, poll_s=0.1,
                max_attempts=3, backoff_base_s=0.0, heartbeat_path="/tmp/hb")
    base.update(kw)
    return NSettings(**base)


def _ingest(db, settings, **over):
    p = FalcoPayload(**{**load_fixture("falco_webhook.json"), **over})
    return ingest_falco(db, settings, p, via="webhook")


def test_aggregates_same_group_within_window(db, settings):
    _ingest(db, settings, uuid="u1", time="2026-12-16T03:04:00Z")
    _ingest(db, settings, uuid="u2", time="2026-12-16T03:06:00Z")   # 다른 5분 버킷 → 새 이벤트, 같은 group
    sent = []
    c = process_once(db, _ns(), sender=lambda url, text, **k: sent.append(text) or 1)
    assert c == {"sent": 1, "aggregated": 1, "failed": 0, "skipped": 0}
    assert len(sent) == 1 and "/etc/shadow" in sent[0]
    # 창이 지나면 다시 발송
    _ingest(db, settings, uuid="u3", time="2026-12-16T03:12:00Z")
    later = datetime.now(UTC) + timedelta(seconds=61)
    c2 = process_once(db, _ns(), sender=lambda url, text, **k: 1, now=later)
    assert c2["sent"] == 1


def test_below_threshold_not_sent(db, settings):
    _ingest(db, settings, priority="Warning")
    assert process_once(db, _ns(), sender=lambda *a, **k: 1) == {"sent": 0, "aggregated": 0, "failed": 0, "skipped": 0}


def test_retry_then_dead_letter(db, settings):
    _ingest(db, settings)
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(500)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    sender = lambda url, text, **k: slack.send(url, text, client=client, sleep=lambda s: None, **k)  # noqa: E731
    assert process_once(db, _ns(), sender=sender)["failed"] == 1
    assert len(calls) == 3
    assert db.execute("select count(*) n from dead_letter where stage='notify'").fetchone()["n"] == 1


def test_retry_succeeds_on_third_attempt():
    n = {"i": 0}
    sleeps = []

    def handler(request):
        n["i"] += 1
        return httpx.Response(200 if n["i"] == 3 else 500)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert slack.send("http://x/hooks/y", "hi", client=client, sleep=sleeps.append, backoff_base_s=1.0) == 3
    assert sleeps == [1.0, 2.0]


def test_no_webhook_skips(db, settings):
    _ingest(db, settings)
    assert process_once(db, _ns(webhook_url=""), sender=lambda *a, **k: pytest.fail("sent"))["skipped"] == 1


def test_redact_hides_webhook_path():
    assert slack.redact("https://hooks.slack.com/services/T000/B000/XXXX") == "https://hooks.slack.com/…"


def test_renotify_after_window_for_same_event(db, settings):
    """같은 5분 버킷(같은 이벤트)이라도 60초 창이 지난 뒤 다시 발생하면 다시 알린다."""
    _ingest(db, settings, uuid="r1", time="2026-12-16T03:00:10Z")
    sent = []
    snd = lambda url, text, **k: sent.append(text) or 1  # noqa: E731
    assert process_once(db, _ns(), sender=snd)["sent"] == 1
    _ingest(db, settings, uuid="r2", time="2026-12-16T03:00:20Z")       # merged (x2)
    assert process_once(db, _ns(), sender=snd)["aggregated"] == 1         # 60초 안 → 집계
    _ingest(db, settings, uuid="r3", time="2026-12-16T03:00:30Z")       # merged (x3)
    later = datetime.now(UTC) + timedelta(seconds=61)
    assert process_once(db, _ns(), sender=snd, now=later)["sent"] == 1    # 창 지난 뒤 → 재발송
    assert len(sent) == 2 and "(x3 in 5m)" in sent[1]
    assert process_once(db, _ns(), sender=snd, now=later) == {"sent": 0, "aggregated": 0, "failed": 0, "skipped": 0}
