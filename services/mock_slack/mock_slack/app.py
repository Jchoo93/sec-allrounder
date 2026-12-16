"""POST /hooks/{name}       Slack 웹훅 흉내 (메모리에 저장)
POST /control/fail?n=N     다음 N번 요청을 500 으로 실패 (재시도 테스트용)
GET  /messages             받은 메시지
POST /control/reset        초기화
GET  /healthz
"""
from __future__ import annotations

import os
import threading
import time

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse

app = FastAPI(title="mock-slack", docs_url=None, redoc_url=None, openapi_url=None)
_lock = threading.Lock()
_state: dict = {"messages": [], "fail_next": 0, "failures_served": 0}


@app.post("/hooks/{name}")
async def hook(name: str, request: Request):
    body = await request.json()
    with _lock:
        if _state["fail_next"] > 0:
            _state["fail_next"] -= 1
            _state["failures_served"] += 1
            return PlainTextResponse("simulated failure", status_code=500)
        _state["messages"].append({"hook": name, "text": str(body.get("text", ""))[:4000], "at": time.time()})
    return PlainTextResponse("ok")


@app.post("/control/fail")
def fail(n: int = Query(1, ge=0, le=100)):
    with _lock:
        _state["fail_next"] = n
    return {"fail_next": n}


@app.post("/control/reset")
def reset():
    with _lock:
        _state.update(messages=[], fail_next=0, failures_served=0)
    return {"ok": True}


@app.get("/messages")
def messages():
    with _lock:
        return JSONResponse({"count": len(_state["messages"]), "failures_served": _state["failures_served"],
                             "messages": list(_state["messages"])})


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


def main() -> None:
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "9000")), access_log=False)


if __name__ == "__main__":
    main()
