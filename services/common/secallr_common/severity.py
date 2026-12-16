"""정규화 심각도와 순서."""
from __future__ import annotations

ORDER = ["info", "low", "medium", "high", "critical"]


def rank(sev: str) -> int:
    return ORDER.index(sev) if sev in ORDER else -1


def at_least(min_sev: str) -> list[str]:
    """min_sev 이상인 심각도 목록. 알 수 없는 값이면 ValueError (조용히 넘기지 않는다)."""
    if min_sev not in ORDER:
        raise ValueError(f"unknown severity: {min_sev}")
    return ORDER[ORDER.index(min_sev):]
