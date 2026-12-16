#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v gitleaks >/dev/null; then
  echo "gitleaks 미설치: https://github.com/gitleaks/gitleaks/releases 에서 설치" >&2; exit 1
fi
# .env·.run(인증서) 는 git 에 들어가지 않는 런타임 비밀이라 검사 대상에서 뺀다(.gitleaksignore 대신 경로 제외).
exec gitleaks detect --no-git --redact --no-banner -s . -c .gitleaks.toml
