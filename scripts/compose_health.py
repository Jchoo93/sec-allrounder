#!/usr/bin/env python3
"""`docker compose ps -a --format json` 출력을 읽어 "<전체> <미준비> <요약>" 한 줄을 출력한다."""
import json
import sys


def state(row: dict) -> str:
    if row.get("Health"):
        return row["Health"]
    return "healthy" if row.get("State") == "running" else str(row.get("State"))


rows: list[dict] = []
for line in sys.stdin.read().splitlines():
    line = line.strip()
    if not line:
        continue
    v = json.loads(line)
    rows.extend(v if isinstance(v, list) else [v])
rows = [r for r in rows if r.get("Service") != "generator"]
bad = [f"{r['Service']}={state(r)}" for r in rows if state(r) != "healthy"]
print(len(rows), len(bad), ",".join(bad) or "-")
