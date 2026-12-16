"""컨테이너 healthcheck: 메인 루프가 30초 안에 heartbeat 를 남겼는지 확인."""
from __future__ import annotations

import os
import sys
import time

path = os.environ.get("NOTIFY_HEARTBEAT_PATH", "/tmp/notifier.heartbeat")  # noqa: S108
try:
    age = time.time() - float(open(path).read().strip())
except (OSError, ValueError):
    sys.exit(1)
sys.exit(0 if age < 30 else 1)
