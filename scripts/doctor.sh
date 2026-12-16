#!/usr/bin/env bash
# 설치 전 환경 점검. 실패 항목이 있으면 종료 코드 1. 아무것도 바꾸지 않는다(읽기 전용).
set -uo pipefail
cd "$(dirname "$0")/.."
pass=0; warn=0; fail=0
row() { printf '%-6s %-22s %s\n' "$1" "$2" "$3"; case $1 in OK) pass=$((pass+1));; WARN) warn=$((warn+1));; *) fail=$((fail+1));; esac; return 0; }

echo "항목    점검                    결과"
os=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || uname -s)
[[ $(uname -s) == Linux ]] && row OK "OS" "$os" || row WARN "OS" "$os (Falco 불가 → PROFILE=lite)"
kv=$(uname -r); maj=${kv%%.*}; rest=${kv#*.}; min=${rest%%.*}
if (( maj > 5 || (maj == 5 && min >= 8) )); then row OK "커널 ≥ 5.8" "$kv"; else row WARN "커널 ≥ 5.8" "$kv (modern_ebpf 불가 → PROFILE=lite)"; fi
[[ -r /sys/kernel/btf/vmlinux ]] && row OK "BTF" "/sys/kernel/btf/vmlinux" || row WARN "BTF" "없음 (modern_ebpf 불가 → PROFILE=lite)"
if command -v docker >/dev/null && dv=$(docker version --format '{{.Server.Version}}' 2>/dev/null); then
  (( ${dv%%.*} >= 26 )) && row OK "Docker ≥ 26" "$dv" || row FAIL "Docker ≥ 26" "$dv"
else row FAIL "Docker" "docker 데몬에 접속 불가"; fi
cv=$(docker compose version --short 2>/dev/null) && row OK "Docker Compose" "$cv" || row FAIL "Docker Compose" "docker compose 플러그인 없음"
mem=$(awk '/MemTotal/{printf "%d", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo 0)
(( mem >= 15 )) && row OK "RAM ≥ 16GB" "${mem}GB" || { (( mem >= 8 )) && row WARN "RAM ≥ 16GB" "${mem}GB (lite 권장)" || row FAIL "RAM" "${mem}GB"; }
disk=$(df -Pk . | awk 'NR==2{printf "%d", $4/1024/1024}')
(( disk >= 60 )) && row OK "디스크 ≥ 60GB" "${disk}GB 여유" || { (( disk >= 25 )) && row WARN "디스크 ≥ 60GB" "${disk}GB 여유" || row FAIL "디스크" "${disk}GB 여유"; }
mmc=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
(( mmc >= 262144 )) && row OK "vm.max_map_count" "$mmc" || row FAIL "vm.max_map_count" "$mmc → sudo sysctl -w vm.max_map_count=262144"
command -v ss >/dev/null || row WARN "포트 점검" "ss 명령 없음 (iproute2) → 건너뜀"
for p in 443/tcp 1514/tcp 1515/tcp 514/udp 55000/tcp 9200/tcp 8080/tcp 9000/tcp; do
  n=${p%/*}; proto=${p#*/}
  if command -v ss >/dev/null; then
    flag=$([[ $proto == udp ]] && echo -lunH || echo -ltnH)
    if ss $flag "sport = :$n" 2>/dev/null | grep -q .; then
      docker ps --format '{{.Ports}}' 2>/dev/null | grep -q ":$n->" && row OK "포트 $p" "secallr 사용 중" || row FAIL "포트 $p" "다른 프로세스가 사용 중"
    else row OK "포트 $p" "비어 있음"; fi
  fi
done
if [[ -f compose/.versions.env ]] && docker info >/dev/null 2>&1; then
  img=$(sed -n 's/^DEMO_SHELL=//p' compose/.versions.env)
  if docker run --rm --pull missing --cap-drop ALL --cap-add SYS_ADMIN --cap-add SYS_RESOURCE "$img" true >/dev/null 2>&1; then
    row OK "Falco 권한" "SYS_ADMIN·SYS_RESOURCE 부여 가능"
  else row WARN "Falco 권한" "컨테이너에 SYS_RESOURCE 부여 불가 → PROFILE=lite"; fi
fi
command -v python3 >/dev/null && row OK "python3" "$(python3 -V 2>&1)" || row FAIL "python3" "없음 (scripts/*.py 실행에 필요)"
command -v make >/dev/null && row OK "make" "$(make -v | head -1)" || row FAIL "make" "없음"
command -v gitleaks >/dev/null && row OK "gitleaks" "$(gitleaks version 2>/dev/null)" || row WARN "gitleaks" "없음 (make lint 에 필요)"
echo "합계: OK $pass / WARN $warn / FAIL $fail"
(( fail == 0 ))
