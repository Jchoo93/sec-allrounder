#!/usr/bin/env bash
# 사용법: run-tests.sh <docker compose ... -f compose/docker-compose.test.yml>
# 일회용 tmpfs Postgres + 테스트 컨테이너. 끝나면 테스트 프로젝트만 정리(운영 볼륨 무관).
set -uo pipefail
"$@" build tests >/dev/null || exit 1
"$@" run --rm tests
rc=$?
"$@" down --remove-orphans >/dev/null 2>&1
exit "$rc"
