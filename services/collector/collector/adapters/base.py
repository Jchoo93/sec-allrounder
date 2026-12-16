from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Protocol


class WazuhAdapter(Protocol):
    """collector 는 이 인터페이스만 안다. 5.x 전환 시 구현체만 바꾼다."""

    def iter_alerts(self) -> Iterator[dict[str, Any]]:
        """아직 처리하지 않은 알림을 순서대로 돌려준다. 다 읽으면 끝난다(블록하지 않음)."""
        ...

    def commit(self) -> None:
        """iter_alerts 로 돌려준 알림까지 처리 완료로 표시한다."""
        ...

    def health(self) -> dict[str, Any]:
        ...
