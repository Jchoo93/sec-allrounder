"""Wazuh 버전 어댑터. 4.x 와 5.x 의 수집 경로 차이를 여기서만 흡수한다(스펙 2.4)."""
from .base import WazuhAdapter
from .wazuh4 import Wazuh4Adapter

__all__ = ["WazuhAdapter", "Wazuh4Adapter"]
