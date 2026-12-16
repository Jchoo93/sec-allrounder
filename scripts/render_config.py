#!/usr/bin/env python3
"""설정 '데이터' 렌더러. .env 의 비밀값으로 .run/ 아래 런타임 파일을 만든다(git 밖, 디렉토리 0700).

- .run/wazuh/ossec.conf          = 업스트림 wazuh_manager.conf + config/wazuh/ossec.conf.d/*.xml
- .run/wazuh/internal_users.yml  = 템플릿 + bcrypt 해시(admin, kibanaserver)
- .run/wazuh/wazuh.yml           = 템플릿 + API 비밀번호
값은 절대 출력하지 않는다. bcrypt 가 필요하므로 collector 이미지 안에서 실행한다(make config).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import bcrypt

ROOT = Path(__file__).resolve().parent.parent
RUN = ROOT / ".run" / "wazuh"
UP = ROOT / "config" / "wazuh" / "upstream-v4.14.11"
TPL = ROOT / "config" / "wazuh" / "templates"
REQUIRED = ["WAZUH_INDEXER_PASSWORD", "WAZUH_DASHBOARD_PASSWORD", "WAZUH_API_PASSWORD", "SECALLR_SUBNET"]


def load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
        if "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def bhash(pw: str) -> str:
    # OpenSearch security 는 $2y$/$2a$ 를 쓴다. 알고리즘은 같으므로 접두어만 맞춘다.
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(12)).decode().replace("$2b$", "$2y$", 1)


def write(path: Path, text: str) -> None:
    # .run/ 디렉토리를 0700 으로 막고, 파일은 컨테이너 사용자(wazuh 등)가 읽을 수 있게 0644.
    for d in (ROOT / ".run", path.parent):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o644)


def main() -> int:
    envp = ROOT / ".env"
    if not envp.exists():
        print(".env 없음: make env 먼저", file=sys.stderr)
        return 1
    env = load_env(envp)
    missing = [k for k in REQUIRED if not env.get(k) or env[k] == "CHANGE_ME"]
    if missing:
        print(f".env 값 누락/미변경: {missing}", file=sys.stderr)
        return 1

    ossec = (UP / "wazuh_cluster" / "wazuh_manager.conf").read_text(encoding="utf-8").rstrip() + "\n"
    for extra in sorted((ROOT / "config" / "wazuh" / "ossec.conf.d").glob("*.xml")):
        ossec += "\n" + extra.read_text(encoding="utf-8").replace("{{SECALLR_SUBNET}}", env["SECALLR_SUBNET"])
    write(RUN / "ossec.conf", ossec)

    users = (TPL / "internal_users.yml.tmpl").read_text(encoding="utf-8")
    users = users.replace("{{ADMIN_HASH}}", bhash(env["WAZUH_INDEXER_PASSWORD"]))
    users = users.replace("{{KIBANASERVER_HASH}}", bhash(env["WAZUH_DASHBOARD_PASSWORD"]))
    write(RUN / "internal_users.yml", users)

    wz = (TPL / "wazuh.yml.tmpl").read_text(encoding="utf-8")
    wz = wz.replace("{{WAZUH_API_PASSWORD}}", env["WAZUH_API_PASSWORD"])
    write(RUN / "wazuh.yml", wz)
    print("rendered .run/wazuh/{ossec.conf,internal_users.yml,wazuh.yml}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
