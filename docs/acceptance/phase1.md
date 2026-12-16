# Phase 1 수용 테스트 기록

실행일: 2026-12-16 (UTC 14시대). 빌드 호스트: Ubuntu 24.04.5 / 커널 6.18.44 / Docker 29.10.1 / Compose 5.8.1 / RAM 15GB.
이 호스트는 컨테이너 안이라 Falco(eBPF)를 띄울 수 없어 `PROFILE=lite CONSTRAINED=1 CERTS_SOURCE=github` 로 실행했습니다.
아래 출력은 모두 실제 출력을 그대로 옮긴 것입니다(비밀값 없음).

## 요약

| 스펙 수용 테스트 | 결과 | 비고 |
|---|---|---|
| `make down && make up` → 5분 내 전체 healthy | **통과** | down 14.6초, up 35.7초(healthy 대기 20초), 8개 서비스 |
| `make demo` → 60초 내 Slack | **통과** | 저장·알림 7초, mock Slack 2건(500 응답 2회 뒤 재시도 성공) |
| `psql ... group by 1,2` → 2개 소스 이상 | **통과** | falco, wazuh (`make psql`) |
| `make test` → 12개 이상 | **통과** | 43 passed (일회용 tmpfs Postgres 컨테이너) |
| `gitleaks detect --no-git` → 0건 | **통과** | `no leaks found` (`.env`, `.run/` 은 런타임 비밀이라 경로 제외) |
| `compose exec collector curl localhost:8080/healthz` → ok | **통과** | `{"status":"ok","db":"ok",...}` |
| P1-02 대시보드 로그인 | **통과** | .env 비밀번호 200, admin/admin 401 |
| P1-03 Falco 기동 + `cat /etc/shadow` 트리거 | **여기서 못 함** | 이 호스트에서 Falco 실행 불가. sidekick 이후 경로는 실제로 검증 |
| 공식 certs generator(`CERTS_SOURCE=packages`) | **여기서 못 함** | 이 망에서 packages.wazuh.com 403. 대체 경로로 생성 |

## 1. make down && make up

```
$ make down
 Network secallr_default Removed
real	0m14.561s

$ make up
 Container secallr-collector-1 Healthy
 Container secallr-notifier-1 Started
 Container secallr-falcosidekick-1 Started
  대기 중   0s  falcosidekick=starting,notifier=starting,wazuh.dashboard=starting,wazuh.indexer=starting,wazuh.manager=starting
  대기 중  10s  wazuh.dashboard=starting,wazuh.manager=starting
전체 healthy: 8개 서비스, 20초
real	0m35.734s
```

```
$ make ps   (이미지 열)
secallr-collector-1         secallr/collector:0.1.0
secallr-falcosidekick-1     falcosecurity/falcosidekick:2.35.1@sha256:a9bb60d2...
secallr-mock-slack-1        secallr/mock-slack:0.1.0
secallr-notifier-1          secallr/notifier:0.1.0
secallr-postgres-1          postgres:16.16-alpine@sha256:32d89e53...
secallr-wazuh.dashboard-1   wazuh/wazuh-dashboard:4.14.11@sha256:af5d2041...
secallr-wazuh.indexer-1     wazuh/wazuh-indexer:4.14.11@sha256:d7ebaad7...
secallr-wazuh.manager-1     wazuh/wazuh-manager:4.14.11@sha256:5294323d...
```

대시보드 로그인(https://localhost/auth/login):

```
dashboard .env pw: 200
dashboard admin/admin: 401
```

## 2. make demo (재기동 직후 1회)

```
== 0. 상태 확인
   [OK]   collector healthz
== ③-a 실패 주입: mock Slack 다음 2회 500
   [OK]   다음 2회 전송 실패하도록 설정
== ① Falco 트리거
   Falco 미기동(PROFILE=lite) → [SIMULATED] 이벤트를 실제 falcosidekick 에 주입
   [OK]   falcosidekick 에 주입(HTTP 200)
== ② Wazuh: logtest + sshd 무차별 대입
   [OK]   wazuh-logtest: id: '5710' / level: '5'
   [OK]   syslog(udp/514) 로 sshd 실패 10줄 전송
== ③-b 실패 주입: 잘못된 JSON 수집
   [OK]   잘못된 JSON → HTTP 422 (dead_letter 기록)
== ④ 60초 안에 저장·알림 확인
   [OK]   Falco → events 저장 + 알림 처리 (7초 이내)
   [OK]   Wazuh → events 저장 + 알림 처리 (7초 이내)
== ⑤ Falco → falcosidekick → Wazuh(syslog) 경로
   [OK]   Wazuh 룰 100202 로 재수신된 같은 Falco 이벤트를 uuid 로 중복 제거 (duplicate=1)
== dead_letter (stage, 건수)
falco-ingest | 5
== notifications (status, 건수)
aggregated | 3 | max_attempts=0
sent | 9 | max_attempts=3
== mock Slack 수신
   메시지 2 건, 시뮬레이션 실패 응답 2 회
   ---
   [HIGH] SECALLR Sensitive file read in container (x3 in 5m)
   source=falco rule=SECALLR Sensitive file read in container host=demo-host
   resource=file:/etc/shadow
   ---
   [HIGH] sshd: brute force trying to get access to the system. Non existent user. (x3 in 5m)
   source=wazuh rule=5712 host=wazuh.manager
   resource=account:demo
DEMO: PASS
```

`max_attempts=3` 은 첫 알림이 500 두 번 뒤 세 번째에 성공했다는 뜻입니다. 데모를 60초 안에 다시 돌리면 같은 group_key 는 aggregated 로 합쳐지고 새 Slack 메시지가 없을 수 있습니다(정상, 스크립트가 INFO 로 표시).

## 3. psql

```
$ make psql
 source | severity | count
--------+----------+-------
 falco  | high     |     3
 wazuh  | high     |     2
 wazuh  | medium   |     1
(3 rows)
```

## 4. make test

```
$ make test
 Container secallr-test-test-db-1 Healthy
...........................................                              [100%]
43 passed in 2.31s
```

## 5. make lint (ruff + gitleaks detect --no-git)

```
All checks passed!
INF scanned ~416006 bytes (416.01 KB) in 213ms
INF no leaks found
```

## 6. healthz

```
$ docker compose exec collector curl -s localhost:8080/healthz
{"status":"ok","db":"ok","tail":{"alive":true,"health":{"adapter":"wazuh4","path":"/wazuh-logs/alerts/alerts.json","error":null}}}
```

## 7. sidekick → Wazuh syslog 디코딩 (wazuh-logtest)

sidekick 이 실제로 보낸 datagram 을 잡아 확인한 형식:
`<3>2026-12-16T14:11:40Z 97449f5958fd Falco[1]: {"uuid":...,"rule":...,"priority":"Error",...}`

```
$ printf '%s\n' '2026-12-16T14:11:40Z 97449f5958fd Falco[1]: {...priority "Error", fd.name "/etc/shadow"...}' \
    | docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-logtest   (발췌)
**Phase 2: Completed decoding.
	name: 'secallr-falcosidekick'
	output_fields.fd.name: '/etc/shadow'
	output_fields.proc.name: 'cat'
	priority: 'Error'
	rule: 'SECALLR Sensitive file read in container'
	uuid: '11111111-2222-3333-4444-555555555555'
**Phase 3: Completed filtering (rules).
	id: '100202'
	level: '10'
	description: 'Falco error: SECALLR Sensitive file read in container'
**Alert to be generated.
```

## 사용자 Linux 호스트에서 남은 확인

1. `make doctor` 가 FAIL 0, Falco 권한 OK 인지 확인
2. `make up` (PROFILE=full 기본, 인증서는 공식 generator 기본) → 전체 healthy
3. `make demo` ① 단계가 `[SIMULATED]` 가 아니라 실제 Falco 트리거(`docker run alpine cat /etc/shadow`)로 돌고 PASS 인지
4. `.env` 에 테스트 워크스페이스 `SLACK_WEBHOOK_URL` 을 넣고 `make demo` → 실제 Slack 에 2건 도착
