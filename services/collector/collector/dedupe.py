"""dedupe_key = sha256(source | tenant | rule_id | host.id | resource.id | floor(occurred_at / 5분)) (스펙 2.6)."""
from __future__ import annotations

import hashlib

from .models import NormalizedEvent

BUCKET_SECONDS = 300


def _h(parts: list[str]) -> str:
    return "sha256:" + hashlib.sha256("|".join(parts).encode()).hexdigest()


def group_key(ev: NormalizedEvent) -> str:
    """시간 버킷이 없는 키. 알림 60초 집계에 쓴다."""
    return _h([ev.source, ev.tenant_id, ev.evidence.rule_id, ev.host.id, ev.resource.id])


def dedupe_key(ev: NormalizedEvent) -> str:
    bucket = int(ev.occurred_at.timestamp()) // BUCKET_SECONDS
    return _h([ev.source, ev.tenant_id, ev.evidence.rule_id, ev.host.id, ev.resource.id, str(bucket)])


def with_keys(ev: NormalizedEvent) -> NormalizedEvent:
    return ev.model_copy(update={"dedupe_key": dedupe_key(ev), "group_key": group_key(ev)})
