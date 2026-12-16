#!/usr/bin/env python3
"""versions.lock.yaml -> compose/.versions.env (KEY=VALUE). 의존성 없이 단순 파싱한다."""
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
lock = root / "versions.lock.yaml"
out = root / "compose" / ".versions.env"
pat = re.compile(r'^\s{2}([A-Z_]+):\s*"([^"]+)"\s*$')
lines, errors = [], []
for raw in lock.read_text(encoding="utf-8").splitlines():
    m = pat.match(raw)
    if not m:
        continue
    key, val = m.groups()
    if val.endswith(":latest") or ":latest@" in val:
        errors.append(f"{key}: latest 태그 금지")
    lines.append(f"{key}={val}")
if errors:
    sys.exit("\n".join(errors))
out.write_text("# generated from versions.lock.yaml — do not edit\n" + "\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote {out.relative_to(root)} ({len(lines)} entries)")
