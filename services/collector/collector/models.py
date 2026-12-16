"""외부 입력(Pydantic, extra=forbid)과 정규화 이벤트(스펙 2.6) 모델."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Source = Literal["wazuh", "falco", "trivy", "nuclei", "guardrail"]
Category = Literal["runtime", "host", "vuln", "misconfig", "secret", "exposure", "ai_guardrail"]


class FalcoPayload(BaseModel):
    """falcosidekick 이 webhook 으로 보내는 Falco 이벤트 (Falco 0.45 json_output + sidekick uuid)."""

    model_config = ConfigDict(extra="forbid")

    uuid: str | None = Field(default=None, max_length=64)
    output: str = Field(max_length=8192)
    priority: str = Field(max_length=32)
    rule: str = Field(min_length=1, max_length=512)
    time: str = Field(max_length=64)
    output_fields: dict[str, Any] = Field(default_factory=dict)
    source: str | None = Field(default=None, max_length=64)
    tags: list[str] | None = None
    hostname: str | None = Field(default=None, max_length=255)


class Host(BaseModel):
    id: str
    name: str | None = None
    ip_hash: str | None = None
    os: str | None = None


class Workspace(BaseModel):
    runtime: str | None = None
    namespace: str | None = None
    workload: str | None = None
    image: str | None = None


class Resource(BaseModel):
    type: str
    id: str


class Actor(BaseModel):
    user: str | None = None
    process: str | None = None
    cmdline_ref: str | None = None


class Evidence(BaseModel):
    rule_id: str
    rule_name: str
    mitre: list[str] = Field(default_factory=list)
    raw_ref: str | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class Triage(BaseModel):
    status: Literal["new", "triaged", "confirmed", "false_positive", "accepted_risk"] = "new"


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    source: Source
    source_event_id: str | None
    occurred_at: datetime
    received_at: datetime
    severity: Severity
    severity_raw: str
    category: Category
    title: str
    host: Host
    workspace: Workspace = Field(default_factory=Workspace)
    resource: Resource
    actor: Actor = Field(default_factory=Actor)
    evidence: Evidence
    dedupe_key: str = ""
    group_key: str = ""
    triage: Triage = Field(default_factory=Triage)
