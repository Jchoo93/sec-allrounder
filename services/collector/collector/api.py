"""collector HTTP API.

POST /v1/ingest/falco  falcosidekick webhook 수신
GET  /v1/events        최근 이벤트 (요약 필드만)
GET  /v1/stats         소스·심각도별 건수
GET  /healthz          DB·tail 상태
"""
from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from secallr_common.db import connect, migrate
from secallr_common.jsonlog import log, setup

from . import store
from .config import Settings
from .models import FalcoPayload
from .pipeline import ingest_falco, metrics
from .tailer import Tailer

logger = setup("collector")


def create_app(settings: Settings | None = None, start_tailer: bool = True) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        with connect(autocommit=False) as c:
            applied = migrate(c)
        log(logger, logging.INFO, "migrated", applied=applied)
        tailer = None
        if start_tailer:
            tailer = Tailer(settings)
            tailer.start()
        app.state.tailer = tailer
        yield
        if tailer:
            tailer.stop_event.set()

    app = FastAPI(title="secallr-collector", version="0.1.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def healthz():
        try:
            with connect(autocommit=True) as c:
                c.execute("select 1")
        except Exception:
            return JSONResponse({"status": "degraded", "db": "down"}, status_code=503)
        t = getattr(app.state, "tailer", None)
        tail = None
        if t is not None:
            tail = {"alive": t.is_alive(), "health": t.adapter.health() if t.adapter else None}
        return {"status": "ok", "db": "ok", "tail": tail}

    @app.post("/v1/ingest/falco")
    async def ingest(request: Request):
        body = await request.body()
        if len(body) > settings.max_body_bytes:
            with connect(autocommit=True) as c:
                store.dead_letter(c, settings.tenant_id, "falco-ingest", "body too large", body[:1024])
            raise HTTPException(status_code=413, detail="payload too large")
        try:
            payload = FalcoPayload.model_validate(json.loads(body))
        except (ValueError, ValidationError) as exc:
            reason = "invalid json" if not isinstance(exc, ValidationError) else "schema: " + ";".join(
                f"{'.'.join(map(str, e['loc']))}:{e['type']}" for e in exc.errors()[:5])
            with connect(autocommit=True) as c:
                store.dead_letter(c, settings.tenant_id, "falco-ingest", reason, body)
            metrics.inc("falco.dead_letter")
            return JSONResponse({"error": "invalid payload"}, status_code=422)
        try:
            with connect(autocommit=False) as c:
                outcome = ingest_falco(c, settings, payload, via="webhook")
        except ValueError as exc:
            with connect(autocommit=True) as c:
                store.dead_letter(c, settings.tenant_id, "falco-normalize", str(exc)[:200], body)
            metrics.inc("falco.dead_letter")
            return JSONResponse({"error": "cannot normalize"}, status_code=422)
        return {"result": outcome}

    @app.get("/v1/events")
    def events(limit: int = Query(50, ge=1, le=500), severity: str | None = None):
        sql = ("select id, source, severity, category, title, occurrence_count, occurred_at, last_seen_at,"
               " host->>'id' as host_id, resource->>'id' as resource_id from events where tenant_id=%s")
        args: list = [settings.tenant_id]
        if severity:
            sql += " and severity=%s"
            args.append(severity)
        sql += " order by occurred_at desc limit %s"
        args.append(limit)
        with connect(autocommit=True) as c:
            return {"events": c.execute(sql, args).fetchall()}

    @app.get("/v1/stats")
    def stats():
        with connect(autocommit=True) as c:
            rows = c.execute(
                "select source, severity, count(*) as events, sum(occurrence_count) as occurrences"
                " from events where tenant_id=%s group by 1,2 order by 1,2", (settings.tenant_id,)
            ).fetchall()
            dl = c.execute("select stage, count(*) as n from dead_letter group by 1 order by 1").fetchall()
        return {"events": rows, "dead_letter": dl, "counters": metrics.snapshot()}

    return app


def main() -> None:
    import uvicorn

    uvicorn.run(create_app(), host=os.environ.get("BIND_HOST", "0.0.0.0"),
                port=int(os.environ.get("PORT", "8080")), log_config=None, access_log=False)


if __name__ == "__main__":
    main()
