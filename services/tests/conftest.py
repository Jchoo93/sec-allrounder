"""테스트 공통. DB 테스트는 임시 Postgres 를 쓴다(운영 DB 를 절대 건드리지 않음).

우선순위: TEST_DATABASE_URL → 로컬 initdb 로 임시 클러스터 → 둘 다 없으면 DB 테스트 skip.
"""
from __future__ import annotations

import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "common", ROOT / "collector", ROOT / "notifier", ROOT / "mock_slack"):
    sys.path.insert(0, str(p))

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text())


def _pg_bin() -> Path | None:
    for cand in [shutil.which("initdb")] + sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"), reverse=True):
        if cand and os.access(cand, os.X_OK):
            return Path(cand).parent
    return None


@pytest.fixture(scope="session")
def pg_url():
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        # 각 테스트가 public 스키마를 비우므로 이름에 test 가 든 일회용 DB 만 허용
        if "test" not in url.rsplit("/", 1)[-1].split("?")[0]:
            pytest.exit("TEST_DATABASE_URL 의 DB 이름에 'test' 가 있어야 합니다(일회용 DB 전용)", returncode=2)
        yield url
        return
    bindir = _pg_bin()
    if bindir is None:
        pytest.skip("Postgres 없음: TEST_DATABASE_URL 을 주거나 make test(컨테이너)로 실행")
    tmp = tempfile.mkdtemp(prefix="secallr-test-pg-")
    data, sock = Path(tmp) / "data", Path(tmp)
    run_as = []
    if os.geteuid() == 0:  # initdb 는 root 로 못 돈다
        subprocess.run(["chown", "-R", "nobody", tmp], check=True)
        run_as = ["setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups"]
    subprocess.run(run_as + [str(bindir / "initdb"), "-D", str(data), "-U", "test", "--auth=trust", "-E", "UTF8"],
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run(run_as + [str(bindir / "pg_ctl"), "-D", str(data), "-l", str(Path(tmp) / "pg.log"), "-w",
                             "-o", f"-c listen_addresses='' -k {sock} -p 55432", "start"],
                   check=True, stdout=subprocess.DEVNULL)
    try:
        yield f"postgresql://test@/postgres?host={sock}&port=55432"
    finally:
        subprocess.run(run_as + [str(bindir / "pg_ctl"), "-D", str(data), "-m", "fast", "stop"],
                       stdout=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture
def db(pg_url, monkeypatch):
    """테스트마다 빈 스키마. (임시 DB 이므로 drop 이 안전)"""
    import psycopg

    monkeypatch.setenv("DATABASE_URL", pg_url)
    with psycopg.connect(pg_url, autocommit=True) as c:
        c.execute("drop schema if exists public cascade; create schema public;")
    from secallr_common.db import connect, migrate

    conn = connect(autocommit=True)
    migrate(conn)
    yield conn
    conn.close()


@pytest.fixture
def settings():
    from collector.config import Settings

    return Settings(tenant_id="t-test", wazuh_alerts_path="/nonexistent", wazuh_min_level=7,
                    tail_interval_s=0.1, max_body_bytes=64 * 1024)


@pytest.fixture
def wait():
    def _wait(pred, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            if pred():
                return True
            time.sleep(0.05)
        return False
    return _wait
