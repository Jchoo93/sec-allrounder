# 보안 올라운더 (sec-allrounder) — Phase 1

> 고객사 서버 **안에서만** 도는 오픈소스 보안 스택과, 그 위의 수집·정규화·알림 레이어.
> An on-prem, open-source security stack (Wazuh + Falco) with a normalization and alerting layer that keeps customer data inside the customer's network.
> [English](#english) · [라이선스](#라이선스--license) · 구축·월 관제 서비스 소개는 [`site/`](site/index.html)


설치하면 돌아가고, 보안 이벤트가 DB와 Slack까지 도달하는 것을 증명하는 단계입니다.
Wazuh 4.14.11 + Falco 0.45.2 → collector(정규화·중복 제거·Postgres) → notifier(Slack, high 이상, 60초 집계).
AI·리포트·대시보드·멀티테넌트는 Phase 2 이후입니다.

```
Falco ──HTTP──▶ falcosidekick ──webhook──▶ collector ──▶ Postgres ──▶ notifier ──▶ Slack
                       └──syslog udp/514──▶ Wazuh manager ──alerts.json──┘ (tail, uuid 로 중복 제거)
```

## 설치 5단계 (Linux 호스트)

준비물: Ubuntu 22.04+ (커널 5.8+, BTF), Docker 26+, Compose v2, RAM 16GB, 여유 디스크 60GB, `make`, `python3`, `gitleaks`.
포트 443, 1514, 1515, 514/udp, 9200, 55000 이 비어 있어야 합니다. collector 8080 은 127.0.0.1 에만 엽니다.

1. **환경 점검**
   ```bash
   make doctor            # FAIL 0 이어야 진행. Falco 권한이 WARN 이면 PROFILE=lite
   ```
2. **비밀값 생성**
   ```bash
   make env               # .env 생성(32바이트 랜덤, 권한 0600). 값은 화면에 출력하지 않습니다
   ```
   실제 Slack 으로 시험하려면 `.env` 의 `SLACK_WEBHOOK_URL` 에 **테스트용 워크스페이스** 웹훅을 넣습니다.
   비워 두면 로컬 mock-slack 으로만 보냅니다(외부 전송 없음). 고객 채널에 테스트 알림을 보내지 마세요.
3. **기동**
   ```bash
   make up                # 인증서 생성 → 설정 렌더링 → 전체 기동 → healthy 대기(최대 10분)
   ```
   - Falco 를 못 띄우는 호스트(macOS, eBPF 권한 없음): `PROFILE=lite make up`
   - `packages.wazuh.com` 이 막힌 망: `CERTS_SOURCE=github make up` (공식 소스로 인증서 도구 빌드)
   - TLS 검사 프록시 뒤에서 pip 가 인증서 오류를 낼 때: `PIP_CA_BUNDLE=/경로/ca.crt make up` (검증을 끄지 않고 CA 만 추가)
   - rlimit 을 올릴 수 없는 샌드박스·CI 전용: `CONSTRAINED=1` (운영 금지)
4. **데모**
   ```bash
   make demo              # Falco 트리거 + Wazuh logtest·sshd 무차별 대입 + 실패 주입 → 60초 안 알림 확인
   make psql              # source·severity 별 events 건수
   ```
5. **대시보드 로그인**: https://localhost — 사용자 `admin`, 비밀번호는 `.env` 의 `WAZUH_INDEXER_PASSWORD`.
   자체 서명 인증서라 브라우저 경고가 뜹니다. 공식 compose 의 기본 비밀번호(admin/admin 등)는 쓰지 않습니다.

## 자주 쓰는 명령

| 명령 | 설명 |
|---|---|
| `make help` | 전체 목록 |
| `make ps` / `make logs SVC=collector` | 상태 / 로그 |
| `make down` | 중지(볼륨 보존). `-v` 로 데이터를 지우는 명령은 제공하지 않습니다 |
| `make test` | 일회용 tmpfs Postgres 로 단위·통합 테스트 |
| `make lint` | ruff + gitleaks |

Wazuh 룰·디코더(`config/wazuh/`)를 바꾼 뒤에는 매니저 컨테이너를 다시 만들어야 반영됩니다
(설정은 컨테이너 생성 시 복사됨): `docker compose ... up -d --force-recreate --no-deps wazuh.manager`.

## 원칙 (CLAUDE.md 요약)

- 시크릿 하드코딩 금지(`.env.example` 은 `CHANGE_ME`), 모든 이미지 `tag@sha256` 고정(`versions.lock.yaml`)
- 외부 전송은 수집·알림·설치 3종뿐. 원본 로그·명령줄 본문은 저장하지 않고 해시만 남깁니다
- Wazuh 소스는 수정하지 않고 설정·룰·디코더 데이터로만 커스터마이즈합니다
- LLM 은 억제·종료·차단을 결정하지 않습니다(Phase 2 부터, 요약·트리아지 보조만)

문서: `docs/plan-phase1.md`(계획·편차), `docs/acceptance/phase1.md`(수용 테스트 실제 출력), `NOTICE/THIRD_PARTY.md`(라이선스).

## 라이선스 / License

- 이 저장소의 자체 코드: **Apache License 2.0** ([LICENSE](LICENSE))
- `config/wazuh/upstream-v4.14.11/` 는 wazuh-docker 에서 복사한 설정으로 **GPL-2.0** 이 그대로 적용됩니다
- Wazuh·Falco 등은 수정 없이 공식 이미지를 씁니다. 전체 목록: [NOTICE/THIRD_PARTY.md](NOTICE/THIRD_PARTY.md)
- 이 프로젝트는 Wazuh, Inc. 및 Falco 프로젝트와 제휴 관계가 아닙니다. 오픈소스 구성요소는 각 라이선스에 따라 "있는 그대로" 무보증으로 제공됩니다

## English

**sec-allrounder** packages open-source security tools to run entirely inside a customer's own servers,
and adds the layer that one operator needs to run them for several customers. Phase 1 proves the pipeline:

- Wazuh 4.14.11 + Falco 0.45.2 → **collector** (normalize, de-duplicate, store in Postgres) → **notifier** (Slack, severity ≥ high, 60-second grouping)
- All images pinned by `tag@sha256` (`versions.lock.yaml`); secrets generated at install (`make env`), never committed
- No outbound traffic except collection, alerting and package installs. Raw logs and command lines are stored only as hashes
- AI triage, monthly reports, vulnerability scanning (Trivy/Nuclei) and multi-tenancy come in later phases

Quick start on a Linux host (Ubuntu 22.04+, Docker 26+, Compose v2, 16 GB RAM):

```bash
make doctor   # host checks, must show FAIL 0
make env      # writes .env with random secrets (mode 0600)
make up       # certs → config render → start → wait for healthy
make demo     # triggers sample events and checks the alert arrives within 60 s
```

Acceptance test output from the Phase 1 build is in `docs/acceptance/phase1.md`.
Licensed under Apache-2.0; third-party components keep their own licenses (see `NOTICE/THIRD_PARTY.md`).

