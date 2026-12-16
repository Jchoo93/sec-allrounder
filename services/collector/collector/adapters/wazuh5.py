"""Wazuh 5.x 어댑터 자리. 5.0 은 manager 구조·syslog 수신 방식이 바뀌어 Phase 4 에서 구현한다."""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any


class Wazuh5Adapter:
    def __init__(self, *_: Any, **__: Any) -> None:
        raise NotImplementedError("Wazuh 5.x 어댑터는 Phase 4 범위입니다. 현재는 4.14.11 고정.")

    def iter_alerts(self) -> Iterator[dict[str, Any]]:  # pragma: no cover
        raise NotImplementedError

    def commit(self) -> None:  # pragma: no cover
        raise NotImplementedError

    def health(self) -> dict[str, Any]:  # pragma: no cover
        raise NotImplementedError
