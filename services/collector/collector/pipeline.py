"""원본 → 정규화 → 저장. API(webhook)와 tailer(alerts.json)가 같은 경로를 쓴다."""
from __future__ import annotations

import logging
from typing import Any

import psycopg
from pydantic import ValidationError

from secallr_common.jsonlog import Metrics, log

from . import store
from .config import Settings
from .models import FalcoPayload
from .normalize import falco_to_event, now_utc, relayed_falco, wazuh_to_event

logger = logging.getLogger("collector.pipeline")
metrics = Metrics()


def ingest_falco(conn: psycopg.Connection, settings: Settings, payload: FalcoPayload, via: str) -> str:
    ev = falco_to_event(payload, settings.tenant_id, now_utc(), via=via)
    outcome = store.save_event(conn, ev)
    metrics.inc(f"falco.{outcome}")
    log(logger, logging.INFO, "event", source="falco", via=via, outcome=outcome,
        severity=ev.severity, rule_id=ev.evidence.rule_id, event_id=ev.id)
    return outcome


def ingest_wazuh_alert(conn: psycopg.Connection, settings: Settings, alert: dict[str, Any]) -> str:
    """Wazuh 알림 1건. falcosidekick→syslog 로 온 Falco 이벤트는 Falco 로 되돌려 uuid 로 중복 제거한다."""
    try:
        relayed = relayed_falco(alert)
    except ValidationError:
        relayed = None
    if relayed is not None:
        return ingest_falco(conn, settings, relayed, via="wazuh-syslog")

    level = int((alert.get("rule") or {}).get("level", 0))
    if level < settings.wazuh_min_level:
        metrics.inc("wazuh.below_min_level")
        return "skipped"
    ev = wazuh_to_event(alert, settings.tenant_id, now_utc())
    outcome = store.save_event(conn, ev)
    metrics.inc(f"wazuh.{outcome}")
    log(logger, logging.INFO, "event", source="wazuh", outcome=outcome, severity=ev.severity,
        rule_id=ev.evidence.rule_id, event_id=ev.id)
    return outcome
