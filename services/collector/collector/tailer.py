"""alerts.json 을 주기적으로 읽어 파이프라인에 넣는 백그라운드 스레드."""
from __future__ import annotations

import contextlib
import json
import logging
import threading
import time

from secallr_common.db import connect
from secallr_common.jsonlog import log

from . import store
from .adapters import Wazuh4Adapter
from .config import Settings
from .pipeline import ingest_wazuh_alert, metrics

logger = logging.getLogger("collector.tailer")


class Tailer(threading.Thread):
    def __init__(self, settings: Settings) -> None:
        super().__init__(name="wazuh-tailer", daemon=True)
        self.settings = settings
        self.stop_event = threading.Event()
        self.last_ok: float | None = None
        self.adapter: Wazuh4Adapter | None = None

    def run_once(self, conn) -> int:
        def bad(line: bytes, reason: str) -> None:
            store.dead_letter(conn, self.settings.tenant_id, "wazuh-tail", reason, line)
            metrics.inc("wazuh.dead_letter")

        adapter = Wazuh4Adapter(
            self.settings.wazuh_alerts_path,
            load_offset=lambda p: store.get_offset(conn, p),
            save_offset=lambda p, i, o: store.set_offset(conn, p, i, o),
            on_bad_line=bad,
        )
        self.adapter = adapter
        n = 0
        for alert in adapter.iter_alerts():
            try:
                ingest_wazuh_alert(conn, self.settings, alert)
            except Exception as exc:  # 한 건 실패가 tail 전체를 멈추지 않게
                store.dead_letter(conn, self.settings.tenant_id, "wazuh-normalize", type(exc).__name__,
                                  json.dumps(alert, sort_keys=True).encode())
                metrics.inc("wazuh.dead_letter")
            n += 1
            if n % 200 == 0:
                adapter.commit()
        adapter.commit()
        self.last_ok = time.time()
        return n

    def run(self) -> None:
        conn = None
        while not self.stop_event.is_set():
            try:
                if conn is None or conn.closed:
                    conn = connect(autocommit=True)
                self.run_once(conn)
            except Exception as exc:
                log(logger, logging.WARNING, "tail error", error=type(exc).__name__)
                if conn is not None:
                    with contextlib.suppress(Exception):
                        conn.close()
                conn = None
            self.stop_event.wait(self.settings.tail_interval_s)
