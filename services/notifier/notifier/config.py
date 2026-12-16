from __future__ import annotations

import os
from dataclasses import dataclass

from secallr_common.severity import ORDER


@dataclass(frozen=True)
class Settings:
    webhook_url: str
    min_severity: str
    window_s: int
    poll_s: float
    max_attempts: int
    backoff_base_s: float
    heartbeat_path: str

    @classmethod
    def from_env(cls) -> Settings:
        sev = os.environ.get("NOTIFY_MIN_SEVERITY", "high").strip().lower()
        if sev not in ORDER:
            raise RuntimeError(f"NOTIFY_MIN_SEVERITY 값이 잘못됨: {sev}")
        return cls(
            webhook_url=os.environ.get("SLACK_WEBHOOK_URL", "").strip(),
            min_severity=sev,
            window_s=int(os.environ.get("NOTIFY_WINDOW_SECONDS", "60")),
            poll_s=float(os.environ.get("NOTIFY_POLL_SECONDS", "2")),
            max_attempts=int(os.environ.get("NOTIFY_MAX_ATTEMPTS", "3")),
            backoff_base_s=float(os.environ.get("NOTIFY_BACKOFF_BASE_SECONDS", "1")),
            heartbeat_path=os.environ.get("NOTIFY_HEARTBEAT_PATH", "/tmp/notifier.heartbeat"),  # noqa: S108 (컨테이너 전용 tmp)
        )
