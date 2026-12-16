"""알림 결정·집계. 같은 group_key 는 60초 창 안에서 한 번만 보내고 나머지는 aggregated 로 묶는다."""
from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg

from secallr_common.jsonlog import log
from secallr_common.severity import ORDER, rank

from . import slack
from .config import Settings

logger = logging.getLogger("notifier")
SEV_ICON = {"critical": "[CRITICAL]", "high": "[HIGH]", "medium": "[MEDIUM]", "low": "[LOW]", "info": "[INFO]"}


def pending_events(conn: psycopg.Connection, min_severity: str, limit: int = 100) -> list[dict[str, Any]]:
    allowed = [s for s in ORDER if rank(s) >= rank(min_severity)]
    return conn.execute(
        """
        select e.id, e.tenant_id, e.source, e.severity, e.title, e.group_key, e.occurrence_count,
               e.occurred_at, e.host->>'name' as host_name, e.host->>'id' as host_id,
               e.resource->>'type' as resource_type, e.resource->>'id' as resource_id,
               e.evidence->>'rule_id' as rule_id
        from events e
        where e.severity = any(%s) and e.occurrence_count > e.notified_count
        order by e.last_seen_at, e.id
        limit %s
        """,
        (allowed, limit),
    ).fetchall()


def recent_sent(conn: psycopg.Connection, tenant_id: str, group_key: str, since: datetime) -> dict | None:
    return conn.execute(
        "select id, sent_at from notifications where tenant_id=%s and group_key=%s and channel='slack'"
        " and status='sent' and sent_at >= %s order by sent_at desc limit 1",
        (tenant_id, group_key, since),
    ).fetchone()


def _iso(v: Any) -> str:
    return v.isoformat() if hasattr(v, "isoformat") else str(v)


def format_message(ev: dict[str, Any]) -> str:
    """원본 로그는 넣지 않는다. 요약 필드만."""
    host = ev.get("host_name") or ev.get("host_id") or "-"
    lines = [
        f"{SEV_ICON.get(ev['severity'], '')} {ev['title']}"
        + (f" (x{ev['occurrence_count']} in 5m)" if ev.get("occurrence_count", 1) > 1 else ""),
        f"source={ev['source']} rule={ev.get('rule_id') or '-'} host={host}",
        f"resource={ev.get('resource_type') or '-'}:{ev.get('resource_id') or '-'}",
        f"occurred_at={_iso(ev['occurred_at'])} tenant={ev['tenant_id']} event={ev['id']}",
    ]
    return "\n".join(lines)


def _record(conn, ev, status, *, parent_id=None, attempts=0, error=None, sent=False) -> int:
    """알림 결과를 남기고 이벤트의 notified_count 를 현재 발생 수로 올린다(한 트랜잭션)."""
    with conn.transaction():
        row = conn.execute(
            "insert into notifications (tenant_id, event_id, group_key, channel, status, parent_id, attempts,"
            " error, sent_at, occurrence_count) values (%s,%s,%s,'slack',%s,%s,%s,%s,%s,%s) returning id",
            (ev["tenant_id"], ev["id"], ev["group_key"], status, parent_id, attempts, error,
             datetime.now(UTC) if sent else None, ev["occurrence_count"]),
        ).fetchone()
        conn.execute("update events set notified_count = greatest(notified_count, %s) where id = %s",
                     (ev["occurrence_count"], ev["id"]))
    return int(row["id"])


def process_once(
    conn: psycopg.Connection, settings: Settings, *, sender=slack.send, now: datetime | None = None
) -> dict[str, int]:
    counts = {"sent": 0, "aggregated": 0, "failed": 0, "skipped": 0}
    for ev in pending_events(conn, settings.min_severity):
        t = now or datetime.now(UTC)
        if not settings.webhook_url:
            _record(conn, ev, "skipped", error="SLACK_WEBHOOK_URL unset")
            counts["skipped"] += 1
            continue
        prev = recent_sent(conn, ev["tenant_id"], ev["group_key"], t - timedelta(seconds=settings.window_s))
        if prev:
            _record(conn, ev, "aggregated", parent_id=prev["id"])
            counts["aggregated"] += 1
            continue
        try:
            n = sender(settings.webhook_url, format_message(ev), attempts=settings.max_attempts,
                       backoff_base_s=settings.backoff_base_s)
            _record(conn, ev, "sent", attempts=n, sent=True)
            counts["sent"] += 1
            log(logger, logging.INFO, "sent", event_id=ev["id"], severity=ev["severity"], attempts=n,
                webhook=slack.redact(settings.webhook_url))
        except slack.SendError as exc:
            _record(conn, ev, "failed", attempts=settings.max_attempts, error=str(exc)[:200])
            conn.execute(
                "insert into dead_letter (tenant_id, stage, reason, payload_hash, payload_size)"
                " values (%s,'notify',%s,%s,0)",
                (ev["tenant_id"], f"slack: {exc}"[:200], f"event:{ev['id']}"),
            )
            counts["failed"] += 1
            log(logger, logging.WARNING, "send failed → dead_letter", event_id=ev["id"], error=str(exc))
    return counts
