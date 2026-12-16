# 보안 올라운더 Phase 1. `make help` 로 목록을 본다.
SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

# full = Wazuh+Falco, lite = Falco 제외(macOS·eBPF 불가 환경)
PROFILE ?= full
# dev = mock-slack 포함(SLACK_WEBHOOK_URL 비면 로컬로만 전송), prod = 실제 웹훅 필요
ENV ?= dev
# 1 = rlimit 을 올릴 수 없는 제한된 호스트(일부 CI·샌드박스)용 오버라이드 추가. 운영 금지
CONSTRAINED ?=

ENVFILES := --env-file .env --env-file compose/.versions.env
FILES    := -f compose/docker-compose.wazuh.yml -f compose/docker-compose.base.yml -f compose/docker-compose.$(strip $(ENV)).yml $(if $(strip $(CONSTRAINED)),-f compose/docker-compose.constrained.yml,)
PROFILES := $(if $(filter full,$(strip $(PROFILE))),--profile falco,)
COMPOSE  := docker compose --project-directory compose $(ENVFILES) $(FILES) $(PROFILES)
CERTS    := docker compose --project-directory compose $(ENVFILES) -f compose/generate-indexer-certs.yml
TESTC    := docker compose --project-directory compose --env-file compose/.versions.env -f compose/docker-compose.test.yml

.PHONY: help env versions build config certs up down ps logs psql demo test test-local lint doctor bundle

help: ## 명령 목록
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  make %-11s %s\n",$$1,$$2}'
	@echo "  변수: PROFILE=full|lite (기본 full), ENV=dev|prod (기본 dev), CONSTRAINED=1 (제한 호스트 전용)"

env: ## .env 생성(랜덤 비밀값, 0600) + 이미지 버전 env 생성
	@scripts/gen-env.sh
	@python3 scripts/lock2env.py

versions: ## versions.lock.yaml → compose/.versions.env
	@python3 scripts/lock2env.py

build: env ## 로컬 이미지(collector/notifier/mock-slack) 빌드
	@$(COMPOSE) build

config: build ## .env 로 Wazuh 런타임 설정(.run/) 렌더링 (값은 출력하지 않음)
	@scripts/render-config.sh

certs: env ## Wazuh 인증서 생성(최초 1회, 공식 certs generator)
	@scripts/make-certs.sh "$(CERTS)"

up: config certs ## 전체 기동 후 healthy 대기 (PROFILE=lite 로 Falco 제외)
	@$(COMPOSE) up -d
	@scripts/wait-healthy.sh 600 $(COMPOSE)

down: ## 중지 (볼륨 보존: -v 는 쓰지 않는다)
	@$(COMPOSE) --profile falco down

ps: ## 서비스 상태
	@$(COMPOSE) ps

logs: ## 로그 (SVC=collector 처럼 지정)
	@$(COMPOSE) logs --tail 200 $(SVC)

Q ?= select source, severity, count(*) from events group by 1,2 order by 1,2;
psql: ## events 조회 (Q="SQL" 로 바꿀 수 있음. 비밀번호는 컨테이너 안 env 사용)
	@$(COMPOSE) exec -T postgres sh -c 'psql -X -U "$$POSTGRES_USER" -d "$$POSTGRES_DB"' <<< "$(Q)"

demo: ## 데모: Falco 트리거 + Wazuh logtest·sshd 무차별 대입 + 실패 주입 → 알림 확인
	@scripts/demo-trigger.sh $(strip $(PROFILE)) $(COMPOSE)

test: versions ## 단위+통합 테스트 (일회용 tmpfs Postgres 컨테이너)
	@scripts/run-tests.sh $(TESTC)

test-local: ## 로컬 파이썬으로 테스트(Postgres initdb 필요)
	@cd services && python3 -m pytest -q

lint: ## ruff + gitleaks
	@ruff check --config services/pyproject.toml services scripts
	@scripts/gitleaks.sh

doctor: ## 설치 전 환경 점검
	@scripts/doctor.sh

bundle: ## (Phase 3 범위) 에어갭 오프라인 번들
	@echo "Phase 3 범위입니다."; exit 1
