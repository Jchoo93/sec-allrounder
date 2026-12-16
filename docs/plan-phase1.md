# Phase 1 작업 계획 (P1-01 ~ P1-07)

작성: 2026-12-16. 범위는 스펙 4.1 Phase 1 뿐(AI·리포트·대시보드·멀티테넌트·K8s 없음).
사용자가 "Wazuh 4.14.11 로 시작하는 기본안 그대로 진행"을 승인해, 항목별 승인 없이 순서대로 구현했습니다.

## 0. 환경 확인 (스펙 5.1 단계 1, 빌드 호스트 실측)

| 항목 | 기준 | 실측 | 판정 |
|---|---|---|---|
| OS | Ubuntu 22.04+ | Ubuntu 24.04.5 LTS | OK |
| 커널 | 5.8+ | 6.18.44 | OK |
| BTF | /sys/kernel/btf/vmlinux | 있음 | OK |
| Docker | 26+ | 29.10.1 | OK |
| Compose | v2 | 5.8.1 (v2 계열 CLI 플러그인의 현재 번호) | OK |
| RAM | 16GB | 15GB (4 CPU) | OK(경계) |
| 디스크 | 60GB 여유 | 시작 시 ~49GB, 이미지 받은 뒤 38GB | WARN |
| vm.max_map_count | 262144 | 262144 | OK |
| Falco modern_ebpf | CAP_SYS_ADMIN·SYS_RESOURCE·BPF, RLIMIT_MEMLOCK | 이 빌드 호스트는 컨테이너 안이라 SYS_RESOURCE 부여 불가 | **불가 → PROFILE=lite** |

Phase 1 을 막는 항목은 Falco 실행 하나였고, 나머지(Wazuh·sidekick·collector·notifier)는 모두 이 호스트에서 실제로 돌렸습니다.
Falco 는 룰 문법 검증(`falco -V`)까지만 했고, 실제 트리거는 사용자 Linux 호스트에서 확인해야 합니다.

## 1. 이미지 (전부 tag@sha256, `versions.lock.yaml` 하나만 수정)

| 키 | 이미지 |
|---|---|
| WAZUH_MANAGER | wazuh/wazuh-manager:4.14.11@sha256:5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2 |
| WAZUH_INDEXER | wazuh/wazuh-indexer:4.14.11@sha256:d7ebaad728e966403060912bc015a2618e152ac0459b66e8cc91db9ef06eeaea |
| WAZUH_DASHBOARD | wazuh/wazuh-dashboard:4.14.11@sha256:af5d20412a212fe26cabce3e25325ed374d878c5a394524870709697d437d3b4 |
| WAZUH_CERTS_GENERATOR | wazuh/wazuh-certs-generator:0.0.5@sha256:1be9f9abfb6a37ac7bd3d6d707e1b43589c2b81b23c01a46992e93832795abf9 |
| FALCO | falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e |
| FALCOSIDEKICK | falcosecurity/falcosidekick:2.35.1@sha256:a9bb60d2c7742febd912315ca1155839abc0199bf322c58d3adbb8b0849fadb9 |
| POSTGRES | postgres:16.16-alpine@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585 |
| PYTHON_BASE | python:3.12-trixie@sha256:b6c8b3cdda79aab46623f5a2c4a2262cc0f01d430dd5aab7f704c6f39d4bb1ba |
| DEMO_SHELL | alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab |

우리 이미지(secallr/collector·notifier·mock-slack:0.1.0)는 로컬 빌드이며, 레지스트리 digest 는 Phase 3 bundle 에서 기록합니다.

## 2. 작업 체크리스트

- [x] **P1-01 저장소 스캐폴드**
  - 파일: `Makefile`, `versions.lock.yaml`, `scripts/lock2env.py`, `.env.example`, `scripts/gen-env.sh`, `.gitignore`, `.gitleaks.toml`, `.claude/settings.json`, `CLAUDE.md`
  - 검증: `make help`, `make lint`(ruff + `gitleaks detect --no-git`)
- [x] **P1-02 Wazuh 4.14.11 공식 compose 통합**
  - 파일: `config/wazuh/upstream-v4.14.11/`(v4.14.11 태그 커밋 5eb6bcd 그대로 복사, `UPSTREAM.md` 에 sha256·변경 표), `compose/docker-compose.wazuh.yml`, `compose/generate-indexer-certs.yml`, `config/wazuh/templates/`, `scripts/render_config.py`, `scripts/make-certs.sh`
  - 바꾼 것: 평문 기본 비밀번호 → `.env` 값(내부 사용자 해시는 렌더링 시 bcrypt 생성), 경로 → `.run/`, syslog 수신 블록 추가
  - 검증: `make up` 후 전부 healthy, https://localhost 로그인(.env 비밀번호 200 / 기본값 401)
- [x] **P1-03 Falco 0.45.2 + falcosidekick 2.35.1**
  - 파일: `compose/docker-compose.base.yml`(falco 는 `profiles: [falco]`), `config/falco/rules.d/secallr-rules.yaml`, `config/wazuh/decoders/secallr_decoders.xml`, `config/wazuh/rules/secallr_rules.xml`(100200~100203)
  - 경로: Falco HTTP → sidekick → ①collector webhook ②Wazuh syslog udp/514(JSON) → 룰 100202 → alerts.json → collector 가 uuid 로 중복 제거
  - 검증: `falco -V`(룰 문법), `wazuh-logtest` 로 sidekick 실제 datagram 디코딩, `make demo` ⑤단계
- [x] **P1-04 collector**
  - 파일: `services/collector/collector/`(normalize, dedupe, store, adapters/wazuh4·wazuh5, tailer, pipeline, api), `services/common/secallr_common/migrations/001_phase1.sql`
  - 검증: `make test`(정규화·dedupe·API·tail 이어읽기), `curl localhost:8080/healthz`
- [x] **P1-05 notifier**
  - 파일: `services/notifier/notifier/`, `migrations/002_notify_per_occurrence.sql`, `services/mock_slack/`
  - 동작: severity ≥ high, 같은 group_key 는 60초 창 안에서 1건(나머지는 aggregated), 3회 지수 백오프 재시도 후 dead_letter
  - 검증: `make demo` ④단계, `make test`
- [x] **P1-06 demo-trigger**
  - 파일: `scripts/demo-trigger.sh`
  - 단계: ①Falco(컨테이너 안 `cat /etc/shadow`, lite 면 sidekick 에 [SIMULATED] 주입) ②wazuh-logtest + sshd 실패 10줄 syslog ③mock Slack 500 2회 + 잘못된 JSON 422 → 60초 안 알림
- [x] **P1-07 문서·doctor**
  - 파일: `README.md`(설치 5단계), `docs/acceptance/phase1.md`, `scripts/doctor.sh`, `NOTICE/THIRD_PARTY.md`, `tenants/_template/tenant.yaml`

## 3. 스펙과 다르게 한 점 (확인 후 결정)

| 항목 | 스펙 | 실제 | 이유 |
|---|---|---|---|
| Falco 실기동 | 빌드 호스트에서 트리거 | 이 호스트는 lite 로 검증, Falco 는 `falco -V` 까지 | 컨테이너 안이라 SYS_RESOURCE·memlock 불가 |
| collector 포트 | 8080 | `127.0.0.1:8080` 에만 게시 | 수집 API 를 외부에 열지 않음 |
| 마이그레이션 | (도구 미지정) | 번호순 SQL + `schema_migrations` | 의존성 최소화 |
| Python 베이스 | slim 류 | `python:3.12-trixie`(full) | 수용 테스트의 `compose exec collector curl` 에 curl 필요, deb 미러 차단 |
| raw 보관 | raw_ref | 원본 대신 sha256 해시만 | "원본 로그 저장 금지" 규칙 |
| 인증서 | 공식 generator | 기본은 공식 generator, 막힌 망은 `CERTS_SOURCE=github`(공식 소스 sha256 고정 빌드) | 이 호스트에서 packages.wazuh.com 403 |
| 제한 호스트 | — | `CONSTRAINED=1` 오버라이드(memlock·nofile 낮춤, 운영 금지) | 이 호스트 dockerd 한도 memlock 8MiB |
| sidekick syslog 디코딩 | 기본 디코더 | 커스텀 디코더 `secallr-falcosidekick` | Wazuh 4.14 pre-decoder 가 RFC3339 `Z` 헤더를 못 읽음(logtest 로 확인) |
| 60초 집계 키 | 같은 dedupe_key | 같은 group_key(5분 버킷 없는 dedupe 키) | 버킷 경계에서 2건 나가는 것 방지 |
| Compose 버전 표기 | v2 | 5.8.1 | 현재 Compose CLI 플러그인 번호, 문법은 v2 그대로 |
