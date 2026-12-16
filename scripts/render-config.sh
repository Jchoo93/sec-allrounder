#!/usr/bin/env bash
# collector 이미지(bcrypt 포함) 안에서 render_config.py 실행. 네트워크 없음, 호스트 사용자 권한.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source compose/.versions.env; set +a
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD:/repo" -w /repo "$COLLECTOR" python scripts/render_config.py
