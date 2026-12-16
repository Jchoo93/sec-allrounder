# 보안 올라운더 (sec-allrounder)

1인 운영 B2B 보안 턴키 제품. 고객사 온프레미스/전용 VPC 안에서 오픈소스 보안 스택 5종을
Docker Compose로 묶어 기동하고, 그 위의 통합 레이어를 우리가 개발한다.
고객 데이터는 경계 밖으로 나가지 않는다. 이것이 제품의 존재 이유이며 모든 설계의 제약이다.

## 1. 절대 규칙 (위반 시 작업 중단하고 보고)

1. **시크릿 하드코딩 금지.** API 키, 비밀번호, 토큰, 인증서 내용을 코드·YAML·테스트·문서에 쓰지 않는다.
   환경변수 또는 `/run/secrets/*`만 사용한다. 예시값은 `CHANGE_ME`로 쓴다.
2. **무단 외부 전송 금지.** 코드가 외부로 HTTP를 보낼 수 있는 곳은 ① LLM 어댑터(설정이 `local`이면 금지)
   ② 알림 웹훅(테넌트 설정에 등록된 URL) ③ 패키지 설치 3곳뿐이다. 그 외 telemetry·analytics·CRASH
   리포트·외부 이미지 URL 호출을 추가하지 않는다.
3. **Wazuh 소스 수정 금지.** 업스트림 이미지를 digest로 고정해 그대로 쓴다. 커스터마이즈는
   설정·룰셋·디코더 "데이터"로만. 라이브러리 import·링크 금지, 프로세스 경계(HTTP/파일/DB)만 사용.
4. **LLM이 자동으로 억제/종료/차단 결정을 내리게 하지 않는다.** 사람의 승인 없이 suppression 생성,
   이벤트 close, High/Critical 심각도 하향 금지. 코드로 강제한다.
5. **`latest` 태그 금지.** 모든 이미지는 `tag@sha256:...`. `versions.lock.yaml`만 수정한다.
6. **원본 로그·프롬프트 본문 저장 금지.** 필요한 것은 정규화 필드와 해시뿐이다. raw는 7일 후 삭제.
7. **파괴적 명령 금지.** `docker compose down -v`, `rm -rf`, DB drop은 사용자가 명시하지 않으면 실행하지 않는다.
   테스트는 임시 디렉토리/임시 DB를 쓴다.

## 2. 구조

```
sec-allrounder/
├─ CLAUDE.md
├─ versions.lock.yaml          # 모든 이미지 digest 고정
├─ compose/
│  ├─ docker-compose.base.yml  # 공통
│  ├─ docker-compose.dev.yml
│  └─ docker-compose.prod.yml
├─ tenants/
│  └─ _template/tenant.yaml    # 테넌트 설정 템플릿
├─ services/
│  ├─ collector/               # 수집·정규화·dedupe  (FastAPI)
│  │  ├─ adapters/{wazuh4,wazuh5,falco,trivy,nuclei}.py
│  │  ├─ normalize.py  dedupe.py  api.py  models.py
│  │  └─ tests/fixtures/       # 소스별 원본 샘플 + 기대 정규화 결과
│  ├─ scanner/                 # Trivy/Nuclei 스케줄 실행, 결과 수집
│  ├─ triage/                  # 결정론 게이트 → 클러스터 → LLM → 판정 저장
│  │  ├─ llm/{base,ollama,openai_compat}.py  redact.py  prompts/
│  │  └─ eval/                 # 라벨셋·회귀 결과
│  ├─ notifier/                # Slack/Teams/메일, 집계·억제
│  ├─ reporter/                # 주간/월간 md → PDF
│  └─ dashboard/               # FastAPI + Jinja2 + HTMX (읽기 전용)
├─ config/
│  ├─ wazuh/{rules,decoders,ossec.conf.d}/   # 데이터만. 코드 아님
│  ├─ falco/rules.d/
│  └─ guardrails/              # NeMo config + rails
├─ scripts/  install.sh  doctor.sh  backup.sh  bundle.sh  demo-trigger.sh
├─ docs/     runbook.md  sow.md  security-review.md  acceptance/
└─ NOTICE/   licenses + sbom
```

## 3. 스택

- Python 3.12, FastAPI, SQLAlchemy 2 + Alembic, Pydantic v2, psycopg3
- Postgres 16, Redis 7(선택: 알림 큐)
- Jinja2 + HTMX(대시보드), WeasyPrint(PDF), Noto Sans KR 임베딩
- pytest, ruff, mypy(핵심 모듈), gitleaks, trivy(자기 이미지 스캔)
- 오픈소스: Wazuh 4.14.11, Falco 0.45.2, Trivy 0.77.0, Nuclei v3, NeMo Guardrails 0.25.0

## 4. 명령

```bash
make up            # 전체 기동 (dev)
make down          # 중지 (볼륨 보존)
make test          # 단위 + 통합 (임시 DB)
make lint          # ruff + mypy + gitleaks
make demo          # 데모 이벤트 발생 → 알림 확인
make bundle        # 에어갭용 오프라인 번들 생성
make doctor        # 설치 전 환경 점검
```

## 5. 코딩 규칙

- 모든 외부 입력은 Pydantic으로 검증하고 `extra="forbid"`.
- 시간은 UTC `timestamptz`로 저장, 표시할 때만 KST. naive datetime 금지.
- 모든 I/O 경계(수집·LLM·알림·DB)는 try/except로 감싸고 실패를 삼키지 않는다.
  실패는 구조화 로그(`json`) + 메트릭 카운터로 남긴다.
- 재시도는 지수 백오프 3회, 그 다음 dead-letter 테이블.
- 멱등성: 수집·판정·리포트 생성은 여러 번 실행해도 결과가 같아야 한다.
- 테스트 없는 파서/정규화 코드는 머지하지 않는다. 각 어댑터는 실제 원본 fixture로 골든 테스트.
- 로그에 이메일·IP·계정·토큰 원문을 남기지 않는다(`redact.py` 경유).
- 새 의존성 추가 시 라이선스 확인(Apache/MIT/BSD만. AGPL·SSPL·상용 금지) 후 `NOTICE/` 갱신.

## 6. 완료 정의(DoD)

- [ ] `make test` 통과, 커버리지 핵심 모듈 70% 이상
- [ ] `make lint` 통과(gitleaks 포함)
- [ ] 새 기능의 수용 기준을 `docs/acceptance/`에 명령과 기대 출력으로 기록
- [ ] 실패 모드 1개 이상 테스트로 고정(타임아웃, 빈 응답, 잘못된 JSON)
- [ ] 외부 전송이 늘어났다면 이유와 설정 스위치를 문서화
- [ ] 라이선스 영향이 있으면 `NOTICE/` 갱신
