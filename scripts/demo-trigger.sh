#!/usr/bin/env bash
# make demo. 사용법: demo-trigger.sh <full|lite> <docker compose ...>
#  ① Falco: 컨테이너 안 셸에서 `cat /etc/shadow` (lite 에서는 [SIMULATED] Falco 이벤트를 falcosidekick 에 주입)
#  ② Wazuh: wazuh-logtest 로 sshd 룰 확인 + syslog 로 sshd 무차별 대입 10줄 전송(→ 룰 5712)
#  ③ 실패 주입: 잘못된 JSON 수집 → 422·dead_letter, mock Slack 2회 500 → notifier 재시도
#  → 60초 안에 두 소스 모두 events 저장 + 알림(sent) 확인. 실제 Slack 으로는 보내지 않는다(dev 는 mock).
set -uo pipefail
cd "$(dirname "$0")/.."
profile=$1; shift
C=("$@")
set -a; source compose/.versions.env; set +a

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   [OK]   %s\n' "$*"; }
bad()  { printf '   [FAIL] %s\n' "$*"; fail=1; }
fail=0
x() { "${C[@]}" exec -T "$@"; }
sql() { x postgres sh -c 'psql -X -q -A -t -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1' <<<"$1"; }
has_mock=0; "${C[@]}" ps --services --status running 2>/dev/null | grep -qx mock-slack && has_mock=1

say "0. 상태 확인"
if x collector curl -fsS localhost:8080/healthz >/dev/null; then ok "collector healthz"; else bad "collector 미기동 (make up 먼저)"; exit 1; fi
start_ts=$(sql "select to_char(now() at time zone 'utc','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")
echo "   기준 시각(UTC): $start_ts"
dup0=$(x collector curl -fsS localhost:8080/v1/stats | python3 -c 'import json,sys; print(json.load(sys.stdin)["counters"].get("falco.duplicate",0))')

say "③-a 실패 주입: mock Slack 다음 2회 500"
if [[ $has_mock == 1 ]]; then
  x mock-slack curl -fsS -X POST localhost:9000/control/reset >/dev/null
  x mock-slack curl -fsS -X POST "localhost:9000/control/fail?n=2" >/dev/null && ok "다음 2회 전송 실패하도록 설정"
else
  echo "   (prod: mock-slack 없음 → 실제 웹훅으로 1건씩 전송됨)"
fi

say "① Falco 트리거"
falco_running=0; "${C[@]}" ps --services --status running 2>/dev/null | grep -qx falco && falco_running=1
if [[ $profile == full && $falco_running == 1 ]]; then
  docker run --rm --name secallr-demo-shell "$DEMO_SHELL" sh -c 'cat /etc/shadow >/dev/null' \
    && ok "실제 트리거: 컨테이너 안에서 cat /etc/shadow"
else
  echo "   Falco 미기동(PROFILE=$profile) → [SIMULATED] 이벤트를 실제 falcosidekick 에 주입"
  x collector python - <<'PY' && ok "falcosidekick 에 주입(HTTP 200)"
import json, urllib.request, uuid
from datetime import datetime, timezone
now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
ev = {"uuid": str(uuid.uuid4()), "time": now, "priority": "Error", "source": "syscall", "hostname": "demo-host",
      "rule": "SECALLR Sensitive file read in container",
      "output": "[SIMULATED] Sensitive file read in container (file=/etc/shadow process=cat container=secallr-demo-shell)",
      "output_fields": {"container.id": "0d3m0c0nta1n", "container.name": "secallr-demo-shell",
                        "container.image.repository": "alpine", "container.image.tag": "3.21",
                        "fd.name": "/etc/shadow", "proc.name": "cat", "proc.cmdline": "cat /etc/shadow",
                        "user.name": "root"},
      "tags": ["secallr", "container", "filesystem", "mitre_credential_access", "T1003", "simulated"]}
req = urllib.request.Request("http://falcosidekick:2801/", data=json.dumps(ev).encode(),
                             headers={"Content-Type": "application/json"})
assert urllib.request.urlopen(req, timeout=5).status == 200
PY
fi

say "② Wazuh: logtest + sshd 무차별 대입"
line='Dec 16 03:10:00 demo-host sshd[4242]: Failed password for invalid user demo from 192.0.2.10 port 4242 ssh2'
lt=$(x wazuh.manager bash -c "echo '$line' | /var/ossec/bin/wazuh-logtest 2>&1" || true)
if grep -qE "id: '57(10|16)'" <<<"$lt"; then
  ok "wazuh-logtest: $(grep -oE "id: '[0-9]+'" <<<"$lt" | tail -1) / $(grep -oE "level: '[0-9]+'" <<<"$lt" | tail -1)"
else
  bad "wazuh-logtest 결과에 sshd 룰 없음"; echo "$lt" | tail -15
fi
x collector python - <<'PY' && ok "syslog(udp/514) 로 sshd 실패 10줄 전송"
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ts = time.strftime("%b %d %H:%M:%S", time.gmtime())
for i in range(10):
    msg = f"<38>{ts} demo-host sshd[{4242 + i}]: Failed password for invalid user demo from 192.0.2.10 port {40000 + i} ssh2"
    s.sendto(msg.encode(), ("wazuh.manager", 514))
    time.sleep(0.1)
PY

say "③-b 실패 주입: 잘못된 JSON 수집"
code=$(x collector curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
       --data '{"rule": "broken", ' localhost:8080/v1/ingest/falco)
[[ $code == 422 ]] && ok "잘못된 JSON → HTTP 422 (dead_letter 기록)" || bad "잘못된 JSON 응답 코드 $code (기대 422)"

say "④ 60초 안에 저장·알림 확인"
deadline=$(( $(date +%s) + 60 )); falco_ok=0; wazuh_ok=0
# 이번 실행 이후 만들어진 알림 기록(sent = 이번에 발송, aggregated = 60초 창 안의 직전 발송에 합침)
q="select e.source, string_agg(distinct n.status, ',') from events e join notifications n on n.event_id=e.id
   where n.created_at >= '$start_ts'::timestamptz and e.severity in ('high','critical')
     and n.status in ('sent','aggregated') group by 1"
while (( $(date +%s) < deadline )); do
  r=$(sql "$q")
  grep -q '^falco|' <<<"$r" && falco_ok=1
  grep -q '^wazuh|' <<<"$r" && wazuh_ok=1
  (( falco_ok && wazuh_ok )) && break
  sleep 3
done
el=$(( 60 - (deadline - $(date +%s)) ))
(( falco_ok )) && ok "Falco → events 저장 + 알림 처리 (${el}초 이내)" || bad "Falco 이벤트 알림 미확인"
(( wazuh_ok )) && ok "Wazuh → events 저장 + 알림 처리 (${el}초 이내)" || bad "Wazuh 이벤트 알림 미확인"
grep -q aggregated <<<"$r" && echo "   [INFO] 일부는 60초 안 같은 group_key 직전 알림에 합쳐짐(aggregated) — 정상 동작"

say "⑤ Falco → falcosidekick → Wazuh(syslog) 경로"
dup=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  dup=$(x collector curl -fsS localhost:8080/v1/stats | python3 -c 'import json,sys; print(json.load(sys.stdin)["counters"].get("falco.duplicate",0))')
  (( dup > dup0 )) && break; sleep 2
done
if (( dup > dup0 )); then ok "Wazuh 룰 100202 로 재수신된 같은 Falco 이벤트를 uuid 로 중복 제거 (duplicate=$dup)"
else echo "   [INFO] syslog 경로 재수신 아직 없음 (알림 판정에는 영향 없음)"; fi

say "events (source, severity, 건수, 발생합계)"
sql "select source||' | '||severity||' | '||count(*)||' | '||sum(occurrence_count) from events group by source, severity order by 1"
say "dead_letter (stage, 건수)"
sql "select stage||' | '||count(*) from dead_letter group by stage order by stage"
say "notifications (status, 건수)"
sql "select status||' | '||count(*)||' | max_attempts='||max(attempts) from notifications group by status order by 1"
if [[ $has_mock == 1 ]]; then
  say "mock Slack 수신"
  x mock-slack curl -fsS localhost:9000/messages | python3 -c '
import json, sys
m = json.load(sys.stdin)
print("   메시지", m["count"], "건, 시뮬레이션 실패 응답", m["failures_served"], "회")
if m["count"] == 0:
    print("   [INFO] 이번 실행분이 모두 60초 창 안 직전 알림에 합쳐져 새 메시지가 없음. 60초 뒤 다시 실행하면 발송됩니다.")
for x in m["messages"]:
    print("   ---"); print("\n".join("   " + l for l in x["text"].splitlines()))'
fi
[[ $has_mock == 1 ]] && x mock-slack curl -fsS -X POST "localhost:9000/control/fail?n=0" >/dev/null
echo
if (( fail )); then echo "DEMO: FAIL"; exit 1; fi
echo "DEMO: PASS"
