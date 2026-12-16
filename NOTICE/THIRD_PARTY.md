# 서드파티 구성요소와 라이선스 / Third-party components

**이 저장소의 자체 코드**(services/, scripts/, config/ 의 우리 룰·디코더·템플릿, site/, Makefile, compose 중 직접 작성한 파일)는
[Apache License 2.0](../LICENSE) 으로 공개합니다. 아래 서드파티 구성요소는 각자의 라이선스를 따르며,
Apache-2.0 이 그 라이선스를 바꾸지 않습니다. 특히 `config/wazuh/upstream-v4.14.11/` 의 파일은 wazuh-docker 에서
복사한 것으로 **GPL-2.0** 이 그대로 적용됩니다(`wazuh-docker-LICENSE` 동봉).

Our own code is licensed under Apache-2.0 (see `LICENSE`). Third-party components below keep their own licenses;
files under `config/wazuh/upstream-v4.14.11/` are copied from wazuh-docker and remain GPL-2.0.
Wazuh is a trademark of Wazuh, Inc.; this project is not affiliated with or endorsed by Wazuh, Inc. or the Falco project.

이 저장소는 아래 구성요소를 **수정하지 않고** 이미지로 가져다 쓰거나, 설정 파일을 복사해 씁니다.
Wazuh 커스터마이즈는 설정·룰·디코더 데이터 파일로만 합니다(소스 수정 없음).

| 구성요소 | 버전 | 쓰는 방식 | 라이선스 |
|---|---|---|---|
| Wazuh manager / indexer / dashboard | 4.14.11 | 공식 이미지(digest 고정) | GPL-2.0 (indexer·dashboard 는 OpenSearch 기반, Apache-2.0 부분 포함) |
| wazuh-docker | v4.14.11 (5eb6bcd) | `config/wazuh/upstream-v4.14.11/` 에 설정 파일 복사 | GPL-2.0 — `wazuh-docker-LICENSE` 동봉 |
| wazuh-certs-generator | 0.0.5 | 공식 이미지 | GPL-2.0 |
| wazuh-installation-assistant | v4.14.11 | `CERTS_SOURCE=github` 일 때만 빌드 시 원본 스크립트를 받아 실행(저장소에는 넣지 않음, sha256 고정) | GPL-2.0 |
| Falco | 0.45.2 | 공식 이미지 | Apache-2.0 |
| falcosidekick | 2.35.1 | 공식 이미지 | MIT |
| PostgreSQL | 16.16 (alpine) | 공식 이미지 | PostgreSQL License |
| Python | 3.12 (trixie) | 우리 이미지의 베이스 | PSF License |
| FastAPI / pydantic | requirements.txt 고정 | 런타임 라이브러리 | MIT |
| Starlette / uvicorn / httpx | 〃 | 〃 | BSD-3-Clause |
| psycopg (binary) | 〃 | 〃 | LGPL-3.0 (동봉 libpq: PostgreSQL License) |
| bcrypt | 〃 | 렌더링 시 Wazuh 내부 사용자 해시 생성 | Apache-2.0 |
| pytest / ruff | requirements-dev.txt | 개발·테스트 전용 | MIT |
| gitleaks | 8.30.1 | 개발 도구(저장소에 미포함) | MIT |
| Pretendard (site/ 웹폰트) | 1.3.9 | 홈페이지가 jsDelivr CDN 에서 불러옴(저장소에 미포함) | SIL Open Font License 1.1 |
| Space Grotesk (site/ 웹폰트) | — | 홈페이지가 Google Fonts 에서 불러옴(저장소에 미포함) | SIL Open Font License 1.1 |

GPL 구성요소는 수정 없이 별도 프로세스(컨테이너)로 실행하며, 우리 코드(collector/notifier)는 HTTP·파일·syslog 로만 연동합니다.
고객 납품 시 이 표와 각 라이선스 원문을 함께 전달합니다(Phase 3 bundle 에서 자동 수집 예정).
