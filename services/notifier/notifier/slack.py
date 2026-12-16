"""Slack Incoming Webhook 전송. 실패 시 지수 백오프(1,2,4…초)로 재시도."""
from __future__ import annotations

import time
from collections.abc import Callable
from urllib.parse import urlsplit

import httpx


def redact(url: str) -> str:
    """로그에는 호스트만 남긴다(웹훅 경로 = 비밀값)."""
    p = urlsplit(url)
    return f"{p.scheme}://{p.hostname}/…" if p.hostname else "(unset)"


class SendError(Exception):
    pass


def send(
    url: str,
    text: str,
    *,
    attempts: int = 3,
    backoff_base_s: float = 1.0,
    client: httpx.Client | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """성공 시 시도 횟수를 돌려준다. 모두 실패하면 SendError."""
    own = client is None
    c = client or httpx.Client(timeout=10.0, follow_redirects=False)
    last = ""
    try:
        for i in range(1, attempts + 1):
            try:
                r = c.post(url, json={"text": text})
                if 200 <= r.status_code < 300:
                    return i
                last = f"http {r.status_code}"
            except httpx.HTTPError as exc:
                last = type(exc).__name__
            if i < attempts:
                sleep(backoff_base_s * (2 ** (i - 1)))
        raise SendError(last)
    finally:
        if own:
            c.close()
