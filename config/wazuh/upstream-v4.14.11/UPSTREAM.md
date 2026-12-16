# Wazuh 공식 single-node 배포 (v4.14.11) 출처

- 저장소: https://github.com/wazuh/wazuh-docker
- 태그: `v4.14.11` (commit `5eb6bcd01bd1b231f391d20634a3e34b443090e2`, 2026-11-18)
- 경로: `single-node/`
- 라이선스: GPLv2 (`NOTICE/wazuh-docker-LICENSE`)

이 폴더의 파일은 업스트림 원본을 **그대로** 복사한 것이다(수정 금지).
비밀번호가 들어 있는 원본 3개는 저장소에 넣지 않고, 아래 해시로 원본 동일성만 기록한다.
비밀값은 `.env`에서 주입되도록 `compose/docker-compose.wazuh.yml`과 `config/wazuh/templates/`로 옮겼다.

| 업스트림 파일 | sha256 | 이 저장소에서 |
|---|---|---|
| single-node/docker-compose.yml | 7921adfba4e426005bea9b07cf2ea3d38cbb558294c78c71e19fd475150e5ac5 | `compose/docker-compose.wazuh.yml` (비밀값→env, 경로→`.run/`, 이미지→digest. 차이는 아래 표) |
| single-node/generate-indexer-certs.yml | 52ee85cc771518de548738c31cd75d3af1af5979c90247e90250f2802fbca889 | `compose/generate-indexer-certs.yml` (이미지 digest, 경로만 변경) |
| config/certs.yml | 01dfd585599e9b8d56c7cafd874eae7ff27ee538af250fc13d55afd1f80abd68 | 그대로 |
| config/wazuh_cluster/wazuh_manager.conf | b137a003c617aee4a980e9eb132ced34c746a7807089a67a107dbbae74518fce | 그대로 + `config/wazuh/ossec.conf.d/*.xml` 블록을 뒤에 덧붙여 `.run/`에 렌더 |
| config/wazuh_dashboard/opensearch_dashboards.yml | 3c25160c3e71d399cb1227b0de73f27bb8322f5b2740a89ea48e5fa4241ee8db | 그대로 |
| config/wazuh_dashboard/wazuh.yml | 250483503e33f7290155316072d89830d82be375843ba91dbc2cfbfa62877aec | 템플릿(`templates/wazuh.yml.tmpl`), API 비밀번호만 env |
| config/wazuh_indexer/internal_users.yml | 51aa50ddb9783a711b923f5fd32010a11fa6a5fa23fb140fd47a3ae3e0c82b2c | 템플릿(`templates/internal_users.yml.tmpl`), admin·kibanaserver 해시만 env에서 생성, 데모 계정 4개 제거 |
| config/wazuh_indexer/wazuh.indexer.yml | 8273837e2047a6a02a05c2ac3802c7d19e578a454e6250e0e1b5e2a8693bf295 | 그대로 |

## compose 차이 (업스트림 → 우리)

| 항목 | 업스트림 | 우리 | 이유 |
|---|---|---|---|
| image | `wazuh/wazuh-*:4.14.11` | `${WAZUH_*}` (= `4.14.11@sha256:…`, versions.lock.yaml) | `latest`/태그 단독 금지 규칙 |
| 비밀번호 6곳 | 평문 기본값 | `${WAZUH_INDEXER_PASSWORD}` 등 | 시크릿 하드코딩 금지 |
| `./config/...` 마운트 | 저장소 상대경로 | `../.run/wazuh/...`(렌더 결과) / `../config/wazuh/upstream-v4.14.11/...` | 렌더된 비밀 포함 파일은 git 밖 |
| 인증서 경로 | `./config/wazuh_indexer_ssl_certs` | `../.run/certs` | git 밖, 0600 |
| 그 외(포트·볼륨·ulimit·links·restart) | — | 동일 | 수정 금지 |

## 업스트림 밖에서 추가한 데이터 파일 (Wazuh 소스 수정 아님)

- `config/wazuh/ossec.conf.d/10-secallr-syslog.xml` — syslog udp/514 수신(내부 대역만 허용)
- `config/wazuh/decoders/secallr_decoders.xml` — falcosidekick syslog(JSON) 디코더. 4.14 pre-decoder 가 RFC3339 `Z` 헤더를 못 읽어 추가
- `config/wazuh/rules/secallr_rules.xml` — Falco 재수신 룰 100200~100203
모두 `/wazuh-config-mount` 로 마운트되어 매니저 컨테이너 생성 시 복사된다. 바꾼 뒤에는 `--force-recreate wazuh.manager`.
