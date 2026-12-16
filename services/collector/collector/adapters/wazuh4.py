"""Wazuh 4.x: /var/ossec/logs/alerts/alerts.json 을 줄 단위로 tail 한다.

- 오프셋(inode, byte)을 DB 에 저장해 재시작 시 이어 읽는다.
- 개행으로 끝난 완전한 줄만 처리한다(쓰는 중인 마지막 줄은 다음 회차).
- inode 가 바뀌거나 파일이 작아지면(로테이션) 처음부터 읽는다.
"""
from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterator
from typing import Any

MAX_LINE = 1024 * 1024


class Wazuh4Adapter:
    def __init__(
        self,
        path: str,
        load_offset: Callable[[str], tuple[int, int] | None],
        save_offset: Callable[[str, int, int], None],
        on_bad_line: Callable[[bytes, str], None] | None = None,
    ) -> None:
        self.path = path
        self._load = load_offset
        self._save = save_offset
        self._bad = on_bad_line
        self._pending: tuple[int, int] | None = None
        self.last_error: str | None = None

    def _start(self, st: os.stat_result) -> int:
        saved = self._load(self.path)
        if saved is None:
            return 0
        inode, off = saved
        if inode != st.st_ino or off > st.st_size:
            return 0
        return off

    def iter_alerts(self) -> Iterator[dict[str, Any]]:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            self.last_error = "alerts file not found"
            return
        except PermissionError:
            self.last_error = "alerts file permission denied"
            return
        self.last_error = None
        off = self._start(st)
        with open(self.path, "rb") as fh:
            fh.seek(off)
            while True:
                line = fh.readline(MAX_LINE + 1)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    if len(line) > MAX_LINE and self._bad:
                        self._bad(line, "line too long")
                        off += len(line)
                        continue
                    break                       # 쓰는 중인 줄
                off += len(line)
                self._pending = (st.st_ino, off)
                text = line.strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except ValueError:
                    if self._bad:
                        self._bad(line, "invalid json")
                    continue
                if isinstance(obj, dict):
                    yield obj
        if self._pending is None:
            self._pending = (st.st_ino, off)

    def commit(self) -> None:
        if self._pending is not None:
            self._save(self.path, *self._pending)
            self._pending = None

    def health(self) -> dict[str, Any]:
        return {"adapter": "wazuh4", "path": self.path, "error": self.last_error}
