"""Postgres 연결과 SQL 마이그레이션.

접속 정보는 libpq 표준 환경변수(PGHOST/PGUSER/PGPASSWORD/PGDATABASE) 또는 DATABASE_URL 에서만 읽는다.
"""
from __future__ import annotations

import os
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_LOCK_ID = 7_351_001  # pg_advisory_lock 키 (마이그레이션 동시 실행 방지)


def connect(autocommit: bool = False) -> psycopg.Connection:
    url = os.environ.get("DATABASE_URL", "")
    return psycopg.connect(url, autocommit=autocommit, row_factory=dict_row, connect_timeout=5)


def migrate(conn: psycopg.Connection, directory: Path = MIGRATIONS_DIR) -> list[str]:
    """번호순 .sql 을 한 번씩만 적용한다(멱등). 적용한 파일명 목록을 돌려준다."""
    applied: list[str] = []
    with conn.transaction():
        conn.execute("select pg_advisory_xact_lock(%s)", (_LOCK_ID,))
        conn.execute(
            "create table if not exists schema_migrations ("
            " name text primary key, applied_at timestamptz not null default now())"
        )
        done = {r["name"] for r in conn.execute("select name from schema_migrations").fetchall()}
        for f in sorted(directory.glob("*.sql")):
            if f.name in done:
                continue
            conn.execute(f.read_text(encoding="utf-8"))
            conn.execute("insert into schema_migrations(name) values (%s)", (f.name,))
            applied.append(f.name)
    return applied
