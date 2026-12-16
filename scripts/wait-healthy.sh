#!/usr/bin/env bash
# 사용법: wait-healthy.sh <timeout초> <docker compose ...>
# 실행 중인 모든 서비스가 healthy(healthcheck 없는 서비스는 running)가 될 때까지 기다린다.
set -uo pipefail
timeout=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
start=$(date +%s)
while :; do
  read -r total bad summary < <("$@" ps -a --format json 2>/dev/null | python3 "$here/compose_health.py")
  el=$(( $(date +%s) - start ))
  if [[ "${total:-0}" -gt 0 && "${bad:-1}" -eq 0 ]]; then
    echo "전체 healthy: ${total}개 서비스, ${el}초"; exit 0
  fi
  if (( el >= timeout )); then
    echo "시간 초과(${timeout}s). 아직 준비 안 됨: ${summary:-?}" >&2; exit 1
  fi
  printf '  대기 중 %3ss  %s\n' "$el" "${summary:-?}"
  sleep 10
done
