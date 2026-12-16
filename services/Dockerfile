# collector / notifier / mock-slack 공용. 베이스는 versions.lock.yaml 의 PYTHON_BASE(tag@digest).
ARG PYTHON_BASE
FROM ${PYTHON_BASE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt /app/requirements.txt
# 회사 TLS 검사 프록시 뒤라면 PIP_CA_BUNDLE=<CA 번들 경로> 로 빌드 (BuildKit secret, 이미지에 남지 않음)
RUN --mount=type=secret,id=pip_ca,required=false \
    if [ -s /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi; \
    pip install -r /app/requirements.txt
RUN groupadd -g 10001 app && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin app
COPY common /app/common
ENV PYTHONPATH=/app/common:/app

FROM base AS collector
COPY collector/collector /app/collector
USER 10001
EXPOSE 8080
CMD ["python", "-m", "collector.api"]

FROM base AS notifier
COPY notifier/notifier /app/notifier
USER 10001
CMD ["python", "-m", "notifier.main"]

FROM base AS mock-slack
COPY mock_slack/mock_slack /app/mock_slack
USER 10001
EXPOSE 9000
CMD ["python", "-m", "mock_slack.app"]

# make test 전용: 단위 + 통합 테스트(일회용 Postgres 컨테이너와 함께 실행)
FROM base AS test
COPY requirements-dev.txt /app/requirements-dev.txt
RUN --mount=type=secret,id=pip_ca,required=false \
    if [ -s /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi; \
    pip install -r /app/requirements-dev.txt
COPY collector/collector /app/collector
COPY notifier/notifier /app/notifier
COPY mock_slack/mock_slack /app/mock_slack
COPY tests /app/tests
COPY pyproject.toml /app/pyproject.toml
USER 10001
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "/app/tests"]
