"""정규화 이벤트 저장. 같은 dedupe_key 는 occurrence_count 증가로 병합한다."""
from __future__ import annotations

import hashlib
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb

from .models import NormalizedEvent

Outcome = Literal["created", "merged", "duplicate"]


def save_event(conn: psycopg.Connection, ev: NormalizedEvent) -> Outcome:
    """한 트랜잭션에서 (1) 소스 이벤트 ID 중복 확인 (2) dedupe_key upsert."""
    with conn.transaction():
        if ev.source_event_id:
            row = conn.execute(
                "insert into ingest_seen (tenant_id, source, source_event_id) values (%s,%s,%s)"
                " on conflict do nothing returning 1",
                (ev.tenant_id, ev.source, ev.source_event_id),
            ).fetchone()
            if row is None:
                return "duplicate"
        row = conn.execute(
            """
            insert into events (id, tenant_id, source, source_event_id, occurred_at, received_at,
              severity, severity_raw, category, title, host, workspace, resource, actor, evidence,
              dedupe_key, occurrence_count, last_seen_at, triage, raw_ref, group_key)
            values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,%s,%s,%s,%s)
            on conflict (tenant_id, dedupe_key) do update
              set occurrence_count = events.occurrence_count + 1,
                  last_seen_at = greatest(events.last_seen_at, excluded.last_seen_at)
            returning (xmax = 0) as inserted
            """,
            (
                ev.id, ev.tenant_id, ev.source, ev.source_event_id, ev.occurred_at, ev.received_at,
                ev.severity, ev.severity_raw, ev.category, ev.title,
                Jsonb(ev.host.model_dump()), Jsonb(ev.workspace.model_dump()),
                Jsonb(ev.resource.model_dump()), Jsonb(ev.actor.model_dump()),
                Jsonb(ev.evidence.model_dump()), ev.dedupe_key, ev.occurred_at,
                Jsonb(ev.triage.model_dump()), ev.evidence.raw_ref, ev.group_key,
            ),
        ).fetchone()
    return "created" if row and row["inserted"] else "merged"


def dead_letter(conn: psycopg.Connection, tenant_id: str | None, stage: str, reason: str, payload: bytes) -> None:
    """실패 원문은 저장하지 않고 해시·크기·사유만 남긴다."""
    conn.execute(
        "insert into dead_letter (tenant_id, stage, reason, payload_hash, payload_size) values (%s,%s,%s,%s,%s)",
        (tenant_id, stage, reason[:500], "sha256:" + hashlib.sha256(payload).hexdigest(), len(payload)),
    )
    if not conn.autocommit:
        conn.commit()


def get_offset(conn: psycopg.Connection, path: str) -> tuple[int, int] | None:
    row = conn.execute('select inode, "offset" from tail_offsets where path=%s', (path,)).fetchone()
    return (int(row["inode"]), int(row["offset"])) if row else None


def set_offset(conn: psycopg.Connection, path: str, inode: int, offset: int) -> None:
    conn.execute(
        'insert into tail_offsets (path, inode, "offset", updated_at) values (%s,%s,%s,now())'
        ' on conflict (path) do update set inode=excluded.inode, "offset"=excluded."offset", updated_at=now()',
        (path, inode, offset),
    )
    if not conn.autocommit:
        conn.commit()
