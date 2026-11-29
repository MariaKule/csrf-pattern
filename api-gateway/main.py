import http.cookiejar
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import Counter, generate_latest, CONTENT_TYPE_LATEST

_client = None


def make_client(**kwargs):
    """Общий HTTP-клиент Gateway.
    Cookie-хранилище клиента отключено: клиент общий для всех пользователей,
    и Set-Cookie от Auth Service не должен сохраняться и подставляться
    в запросы других пользователей (cookie пересылаются явно из запроса)."""
    jar = http.cookiejar.CookieJar(
        policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
    kwargs.setdefault("cookies", jar)
    kwargs.setdefault("timeout", 5.0)
    return httpx.AsyncClient(**kwargs)


def get_client():
    global _client
    if _client is None:
        _client = make_client()
    return _client


@asynccontextmanager
async def lifespan(app):
    yield
    if _client is not None:
        await _client.aclose()


app = FastAPI(title="API Gateway", lifespan=lifespan)
CSRF_URL = os.getenv("CSRF_SERVICE_URL", "http://csrf-service:8000")
AUTH_URL = os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000")
APP_URL = os.getenv("PROTECTED_APP_URL", "http://protected-app:8000")

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SKIP_HEADERS = {"host", "content-length", "connection", "transfer-encoding"}
REQUESTS = Counter("gateway_requests_total", "Proxied requests", ["target"])
BLOCKED = Counter("gateway_csrf_blocked_total", "Requests blocked by CSRF check", ["reason"])

async def csrf_violation(token, cookie, session_id):
    if not token or not cookie:
        return "missing"
    if token != cookie:
        return "mismatch"
    try:
        r = await get_client().post(f"{CSRF_URL}/validate", json={"token": token, "session_id": session_id})
    except httpx.HTTPError:
        return "invalid"
    return None if r.status_code == 200 else "invalid"

@app.middleware("http")
async def csrf_middleware(request: Request, call_next):
    if request.method in SAFE_METHODS:
        return await call_next(request)
    reason = await csrf_violation(
        request.headers.get("X-CSRF-Token"),
        request.cookies.get("XSRF-TOKEN"),
        request.cookies.get("session_id", "")
    )
    if reason:
        BLOCKED.labels(reason).inc()
        return JSONResponse(status_code=403, content={"detail": f"CSRF check failed: {reason}"})
    return await call_next(request)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
async def proxy(path: str, request: Request):
    is_auth = path.startswith("auth/")
    target = AUTH_URL if is_auth else APP_URL
    REQUESTS.labels("auth" if is_auth else "app").inc()
    url = f"{target}/{path}"
    if request.url.query:
        url += "?" + request.url.query
    headers = {k: v for k, v in request.headers.items() if k.lower() not in SKIP_HEADERS}
    try:
        r = await get_client().request(request.method, url, headers=headers, content=await request.body())
    except httpx.HTTPError:
        return JSONResponse(status_code=502, content={"detail": "Bad gateway"})
    out = Response(content=r.content, status_code=r.status_code, media_type=r.headers.get("content-type"))
    for cookie in r.headers.get_list("set-cookie"):
        out.headers.append("set-cookie", cookie)
    return out
