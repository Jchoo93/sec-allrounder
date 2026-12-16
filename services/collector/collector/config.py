from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    tenant_id: str
    wazuh_alerts_path: str
    wazuh_min_level: int
    tail_interval_s: float
    max_body_bytes: int

    @classmethod
    def from_env(cls) -> Settings:
        tenant = os.environ.get("TENANT_ID", "").strip()
        if not tenant:
            raise RuntimeError("TENANT_ID 미설정")
        return cls(
            tenant_id=tenant,
            wazuh_alerts_path=os.environ.get("WAZUH_ALERTS_PATH", "/wazuh-logs/alerts/alerts.json"),
            wazuh_min_level=int(os.environ.get("WAZUH_MIN_LEVEL", "7")),
            tail_interval_s=float(os.environ.get("TAIL_INTERVAL_SECONDS", "1.0")),
            max_body_bytes=int(os.environ.get("MAX_BODY_BYTES", str(256 * 1024))),
        )
