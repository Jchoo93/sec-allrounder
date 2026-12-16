from __future__ import annotations

import contextlib
import logging
import time
from pathlib import Path

from secallr_common.db import connect, migrate
from secallr_common.jsonlog import log, setup

from . import slack
from .config import Settings
from .core import process_once


def main() -> None:
    logger = setup("notifier")
    s = Settings.from_env()
    log(logger, logging.INFO, "start", webhook=slack.redact(s.webhook_url), min_severity=s.min_severity,
        window_s=s.window_s)
    if not s.webhook_url:
        log(logger, logging.WARNING, "SLACK_WEBHOOK_URL 미설정: 알림은 skipped 로만 기록")
    conn = None
    hb = Path(s.heartbeat_path)
    while True:
        try:
            if conn is None or conn.closed:
                conn = connect(autocommit=True)
                migrate(conn)
            c = process_once(conn, s)
            if any(c.values()):
                log(logger, logging.INFO, "batch", **c)
            hb.write_text(str(time.time()))
        except Exception as exc:
            log(logger, logging.WARNING, "loop error", error=type(exc).__name__)
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()
            conn = None
        time.sleep(s.poll_s)


if __name__ == "__main__":
    main()
