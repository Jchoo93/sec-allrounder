"""소스별 원본 → 정규화 이벤트(스펙 2.6). 원문은 저장하지 않고 해시 참조만 남긴다."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import time
from datetime import UTC, datetime
from typing import Any

from .dedupe import with_keys
from .models import (
    Actor,
    Evidence,
    FalcoPayload,
    Host,
    NormalizedEvent,
    Resource,
    Workspace,
)

FALCO_SEVERITY = {
    "emergency": "critical", "alert": "critical", "critical": "critical",
    "error": "high", "warning": "medium", "notice": "low",
    "informational": "info", "info": "info", "debug": "info",
}
_MITRE = re.compile(r"^T\d{4}(\.\d{3})?$")
_FRACTION = re.compile(r"(\.\d{6})\d+")


def new_event_id(now: float | None = None) -> str:
    """시간순 정렬되는 ID: evt_ + ms(13 hex) + 랜덤 16 hex."""
    ms = int((now if now is not None else time.time()) * 1000)
    return f"evt_{ms:013x}{secrets.token_hex(8)}"


def short_hash(value: str, n: int = 16) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:n]


def raw_ref(obj: Any) -> str:
    return short_hash(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str), 32)


def parse_ts(value: str) -> datetime:
    """Falco(나노초, Z)·Wazuh(+0000) 타임스탬프를 UTC aware datetime 으로. naive 금지."""
    v = value.strip()
    v = _FRACTION.sub(r"\1", v)            # 나노초 → 마이크로초
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    m = re.match(r"^(.*[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2})(\d{2})$", v)
    if m:                                   # +0000 → +00:00
        v = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        raise ValueError(f"timezone missing: {value!r}")
    return dt.astimezone(UTC)


def wazuh_severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    if level >= 2:
        return "low"
    return "info"


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _flatten(d: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            out.update(_flatten(v, key))
        else:
            out[key] = v
    return out


# ── Falco ────────────────────────────────────────────────────────────────

def falco_to_event(p: FalcoPayload, tenant_id: str, received_at: datetime, via: str = "webhook") -> NormalizedEvent:
    f = p.output_fields or {}
    sev_raw = p.priority
    severity = FALCO_SEVERITY.get(sev_raw.strip().lower())
    if severity is None:
        raise ValueError(f"unknown falco priority: {sev_raw!r}")
    hostname = p.hostname or "unknown"

    container_id = f.get("container.id")
    in_container = bool(container_id) and container_id != "host"
    image = None
    if f.get("container.image.repository"):
        image = str(f["container.image.repository"])
        if f.get("container.image.tag"):
            image += f":{f['container.image.tag']}"

    if f.get("fd.name"):
        resource = Resource(type="file", id=str(f["fd.name"]))
    elif f.get("proc.exepath") or f.get("proc.name"):
        resource = Resource(type="process", id=str(f.get("proc.exepath") or f.get("proc.name")))
    elif in_container:
        resource = Resource(type="container", id=str(container_id))
    else:
        resource = Resource(type="host", id=hostname)

    cmdline = f.get("proc.cmdline")
    ev = NormalizedEvent(
        id=new_event_id(),
        tenant_id=tenant_id,
        source="falco",
        source_event_id=p.uuid,
        occurred_at=parse_ts(p.time),
        received_at=received_at,
        severity=severity,  # type: ignore[arg-type]
        severity_raw=sev_raw,
        category="runtime",
        title=p.rule,
        host=Host(id=f"host:{hostname}", name=hostname),
        workspace=Workspace(
            runtime="docker" if in_container else None,
            namespace=f.get("k8s.ns.name"),
            workload=f.get("k8s.pod.name") or f.get("container.name"),
            image=image,
        ),
        resource=resource,
        actor=Actor(
            user=f.get("user.name"),
            process=f.get("proc.name"),
            cmdline_ref=short_hash(str(cmdline)) if cmdline else None,
        ),
        evidence=Evidence(
            rule_id=p.rule,                 # Falco 룰은 숫자 ID 가 없어 이름을 ID 로 쓴다
            rule_name=p.rule,
            mitre=[t for t in (p.tags or []) if _MITRE.match(t)],
            raw_ref=raw_ref(p.model_dump()),
            extra={"via": via, "falco_source": p.source},
        ),
    )
    return with_keys(ev)


# ── Wazuh 4.x alerts.json ────────────────────────────────────────────────

def relayed_falco(alert: dict[str, Any]) -> FalcoPayload | None:
    """falcosidekick → syslog → Wazuh 로 온 Falco 이벤트면 FalcoPayload 로 되돌린다(uuid dedupe 용)."""
    data = alert.get("data")
    if not isinstance(data, dict):
        return None
    if not all(isinstance(data.get(k), str) for k in ("uuid", "rule", "priority")):
        return None
    of = data.get("output_fields")
    return FalcoPayload(
        uuid=data["uuid"],
        output=str(data.get("output", ""))[:8192],
        priority=data["priority"],
        rule=data["rule"],
        time=str(data.get("time") or alert.get("timestamp")),
        output_fields=_flatten(of) if isinstance(of, dict) else {},
        source=data.get("source") if isinstance(data.get("source"), str) else None,
        tags=None,
        hostname=data.get("hostname") if isinstance(data.get("hostname"), str) else None,
    )


def wazuh_to_event(alert: dict[str, Any], tenant_id: str, received_at: datetime) -> NormalizedEvent:
    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    level = int(rule.get("level", 0))
    groups = [str(g) for g in rule.get("groups") or []]

    category = "host"
    if "vulnerability-detector" in groups:
        category = "vuln"
    elif "sca" in groups:
        category = "misconfig"

    syscheck = alert.get("syscheck") or {}
    data = alert.get("data") or {}
    location = str(alert.get("location") or "")
    if syscheck.get("path"):
        resource = Resource(type="file", id=str(syscheck["path"]))
    elif isinstance(data, dict) and (data.get("dstuser") or data.get("srcuser")):
        resource = Resource(type="account", id=str(data.get("dstuser") or data.get("srcuser")))
    elif location:
        resource = Resource(type="log", id=short_hash(location) if _is_ip(location) else location)
    else:
        resource = Resource(type="host", id=str(agent.get("name") or "unknown"))

    agent_ip = agent.get("ip")
    ev = NormalizedEvent(
        id=new_event_id(),
        tenant_id=tenant_id,
        source="wazuh",
        source_event_id=str(alert["id"]) if alert.get("id") else None,
        occurred_at=parse_ts(str(alert["timestamp"])),
        received_at=received_at,
        severity=wazuh_severity(level),  # type: ignore[arg-type]
        severity_raw=str(level),
        category=category,  # type: ignore[arg-type]
        title=str(rule.get("description") or f"Wazuh rule {rule.get('id')}"),
        host=Host(
            id=f"agent-{agent.get('id', 'unknown')}",
            name=agent.get("name"),
            ip_hash=short_hash(str(agent_ip)) if agent_ip else None,
        ),
        resource=resource,
        actor=Actor(user=(data.get("srcuser") or data.get("dstuser")) if isinstance(data, dict) else None),
        evidence=Evidence(
            rule_id=str(rule.get("id", "")),
            rule_name=str(rule.get("description", "")),
            mitre=[str(m) for m in ((rule.get("mitre") or {}).get("id") or [])],
            raw_ref=raw_ref(alert),
            extra={"groups": groups, "decoder": (alert.get("decoder") or {}).get("name")},
        ),
    )
    return with_keys(ev)


def now_utc() -> datetime:
    return datetime.now(UTC)
