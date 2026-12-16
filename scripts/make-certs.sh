#!/usr/bin/env bash
# Wazuh 인증서를 한 번만 만든다. 인자: certs compose 명령 전체(문자열).
#
# 기본(CERTS_SOURCE=packages): 공식 wazuh-certs-generator 그대로 실행
#   → 컨테이너가 packages.wazuh.com 에서 wazuh-certs-tool.sh 를 받는다(설치 목적 외부 통신).
# 대안(CERTS_SOURCE=github): packages.wazuh.com 이 막힌 망에서 사용.
#   공식 wazuh-installation-assistant v4.14.11 소스(파일별 sha256 고정)로 같은 도구를 빌드하고,
#   공식 generator 이미지의 entrypoint 중 '다운로드 이후' 부분을 그대로 실행한다(네트워크 없음).
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f .run/certs/root-ca.pem ]]; then echo "인증서 이미 있음 (.run/certs)"; exit 0; fi
mkdir -p .run/certs
chmod 700 .run

if [[ "${CERTS_SOURCE:-packages}" == packages ]]; then
  # shellcheck disable=SC2086
  if $1 run --rm generator; then echo "인증서 생성 완료 (.run/certs)"; exit 0; fi
  echo "공식 generator 실패(packages.wazuh.com 접근 불가일 수 있음). 'CERTS_SOURCE=github make certs' 로 다시 시도하세요." >&2
  exit 1
fi

set -a; source compose/.versions.env; set +a
TAG=v4.14.11
BASE="https://raw.githubusercontent.com/wazuh/wazuh-installation-assistant/$TAG"
B=.run/certtool
mkdir -p "$B/cert_tool" "$B/common_functions"
while read -r sum path; do
  curl -fsSL --proto '=https' -o "$B/$path" "$BASE/$path"
  echo "$sum  $B/$path" | sha256sum -c --quiet - || { echo "sha256 불일치: $path" >&2; exit 1; }
done <<'EOF'
9a508cfccf4a387003ac34bfcdf6f7bcd13f789e77cebaf0f9191e810af928be builder.sh
0662a5cde341fb77d3b34d97d51c295c546b078ea4b3333e9e44e70d0b337e42 cert_tool/certFunctions.sh
f6eac679feb5519d95c41bbd1a901ad4661a78b0e4a721d7cc6098a20834cb1c cert_tool/certMain.sh
d8c8b7a63f20e9c61747a53e278958bc97a490487eba862b03f665d39df8452c cert_tool/certVariables.sh
73b31d0b551119086ed13435675415660838426403b636be9db00500a85c5e97 common_functions/common.sh
f5fa00e61228de637d2f02efc0c266c74139d09dd87dec67f8f16ad6d879a0a5 common_functions/commonVariables.sh
EOF
bash "$B/builder.sh" -c
echo "도구 빌드: $(sha256sum "$B/wazuh-certs-tool.sh" | cut -c1-16)…"

docker run --rm --network none -e CERT_TOOL_VERSION=4.14 \
  -v "$PWD/.run/certs:/certificates" \
  -v "$PWD/config/wazuh/upstream-v4.14.11/certs.yml:/config/certs.yml:ro" \
  -v "$PWD/$B/wazuh-certs-tool.sh:/opt/secallr/wazuh-certs-tool.sh:ro" \
  --entrypoint bash "$WAZUH_CERTS_GENERATOR" -c '
    CERT_TOOL=wazuh-certs-tool.sh; OUTPUT_FILE=/$CERT_TOOL
    cp /opt/secallr/$CERT_TOOL "$OUTPUT_FILE"
    sed -n "/^cp \/config\/certs.yml \/config.yml/,\$p" /entrypoint.sh > /post-download.sh
    source /post-download.sh'
[[ -f .run/certs/root-ca.pem ]] || { echo "인증서 생성 실패" >&2; exit 1; }
echo "인증서 생성 완료 (.run/certs, 소스 빌드 경로)"
