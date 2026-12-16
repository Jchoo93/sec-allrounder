#!/usr/bin/env bash
# .env 가 없으면 .env.example 을 바탕으로 만들고 CHANGE_ME 를 랜덤값으로 바꾼다. 이미 있으면 건드리지 않는다.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f .env ]]; then echo ".env 이미 있음 (유지)"; exit 0; fi
umask 077
rand() {  # 32바이트 랜덤 → 영숫자 32자 + 대/소/숫자/기호 각 1개 보장 (Wazuh 비밀번호 정책)
  local s; s=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)
  printf '%sAa1.' "$s"
}
tmp=$(mktemp)
while IFS= read -r line; do
  if [[ "$line" =~ ^([A-Z_]+)=CHANGE_ME(.*)$ ]]; then
    printf '%s=%s\n' "${BASH_REMATCH[1]}" "$(rand)" >> "$tmp"
  else
    printf '%s\n' "$line" >> "$tmp"
  fi
done < .env.example
mv "$tmp" .env && chmod 600 .env
echo ".env 생성 (0600). 값은 출력하지 않음."
