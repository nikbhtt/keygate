"""The gateway: authenticate by API key, enforce route allowlists, rate limits and quotas, proxy to the upstream,
and write a safe log line for every request."""
from __future__ import annotations

import hmac
import time
import uuid
from urllib.parse import unquote
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .config import Config, hash_key
from .limiter import Limiter, WindowCounter
from .logs import JsonlSink, redact_query

def unsafe_path(path: str) -> str:
    """Return why a request path must be refused before the allowlist check, or "" if it is safe.

    The allowlist compares prefixes of the path as received, but the upstream URL is built by httpx, which
    removes dot segments: /v1/orders/../admin would pass a /v1/orders check and reach /v1/admin. So any dot
    segment, empty segment, backslash or control character is refused, also after one more round of
    percent-decoding (a double-encoded %252e%252e reaches the upstream as %2e%2e, which it may decode)."""
    for candidate in (path, unquote(path)):
        if any(ord(c) < 32 or c in "\\\x7f" for c in candidate):
            return "control character or backslash in path"
        segments = candidate.split("/")[1:]
        if any(seg in (".", "..") for seg in segments):
            return "dot segment in path"
        if any(seg == "" for seg in segments[:-1]):
            return "empty segment in path"
    return ""


HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "transfer-encoding", "upgrade", "host", "content-length"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def create_app(cfg: Config, *, log: JsonlSink | None = None, alerts: JsonlSink | None = None,
               transport: httpx.AsyncBaseTransport | None = None, clock=time.monotonic, wallclock=_utcnow) -> FastAPI:
    app = FastAPI(title="keygate", docs_url=None, redoc_url=None, openapi_url=None)
    log = log or JsonlSink()
    alerts = alerts or JsonlSink()
    limiter = Limiter(cfg.plans)
    auth_fail = WindowCounter(cfg.alerts.auth_window_seconds)
    limited = WindowCounter(cfg.alerts.auth_window_seconds)
    banned: dict[str, float] = {}
    alerted: set[tuple] = set()
    by_hash = {k.key_sha256: k for k in cfg.keys}
    header = cfg.header.lower()
    app.state.log, app.state.alerts, app.state.limiter = log, alerts, limiter

    def alert(kind: str, subject: str, detail: str, now: float, bucket=None) -> None:
        if bucket is None:  # by default at most one alert per subject per window
            bucket = int(now // cfg.alerts.auth_window_seconds)
        if (kind, subject, bucket) in alerted:
            return
        alerted.add((kind, subject, bucket))
        alerts.write({"ts": wallclock().isoformat(timespec="seconds"), "alert": kind, "subject": subject, "detail": detail})

    def find_key(presented: str | None):
        if not presented:
            return None
        h = hash_key(presented)
        for stored, k in by_hash.items():  # constant-time compare of hashes
            if hmac.compare_digest(stored, h):
                return k
        return None

    def route_allowed(method: str, path: str, key) -> bool:
        ok = any(path == r.prefix or path.startswith(r.prefix.rstrip("/") + "/") for r in cfg.routes
                 if method in r.methods)
        if ok and key.routes:
            ok = any(path == p or path.startswith(p.rstrip("/") + "/") for p in key.routes)
        return ok

    @app.get("/_gateway/health")
    async def health():
        return {"status": "ok"}

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def proxy(path: str, request: Request):
        start = clock()
        now = start
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex
        ip = request.client.host if request.client else "unknown"
        upath = "/" + path
        rec = {"ts": wallclock().isoformat(timespec="seconds"), "request_id": rid, "ip": ip, "key_id": None,
               "method": request.method, "path": upath,
               "query": redact_query(request.url.query, cfg.redact_query_params), "status": None,
               "upstream_status": None, "latency_ms": None, "reason": ""}

        def finish(resp: Response, reason: str = "") -> Response:
            rec["status"] = resp.status_code
            rec["reason"] = reason
            rec["latency_ms"] = round((clock() - start) * 1000, 1)
            resp.headers["X-Request-ID"] = rid
            log.write(rec)
            return resp

        def err(status: int, msg: str, reason: str, headers: dict | None = None) -> Response:
            return finish(JSONResponse({"error": msg, "request_id": rid}, status_code=status, headers=headers), reason)

        if banned.get(ip, 0) > now:
            return err(403, "temporarily blocked", "ip banned after repeated auth failures",
                       {"Retry-After": str(int(banned[ip] - now) + 1)})

        key = find_key(request.headers.get(header))
        if key is None or not key.enabled:
            n = auth_fail.add(ip, now)
            if n >= cfg.alerts.auth_failures:
                banned[ip] = now + cfg.alerts.ban_seconds
                alert("auth_failures", ip, f"{n} failed API key attempts in {cfg.alerts.auth_window_seconds}s; "
                                           f"blocked for {cfg.alerts.ban_seconds}s", now)
            return err(401, "missing or invalid API key", "disabled key" if key else "bad key")
        rec["key_id"] = key.id

        why = unsafe_path(upath)
        if why:
            return err(400, "invalid path", why)
        if not route_allowed(request.method, upath, key):
            return err(404, "no such route", "route not allowed")

        body = await request.body()
        if len(body) > cfg.max_body_bytes:
            return err(413, "request body too large", "body too large")

        day = wallclock().date().isoformat()
        d = limiter.check(key.id, key.plan, now, day)
        rl = {"X-RateLimit-Limit": str(d.limit), "X-RateLimit-Remaining": str(d.remaining)}
        if not d.allowed:
            if d.reason == "daily quota exhausted":
                alert("quota_exhausted", key.id, f"{key.owner} used the whole daily quota", now, bucket=day)
                return err(429, "daily quota exhausted", d.reason, rl)
            n = limited.add(key.id, now)
            if n >= cfg.alerts.rate_limited_alert_after:
                alert("rate_limited", key.id, f"{key.owner} hit the rate limit {n} times in "
                                              f"{cfg.alerts.auth_window_seconds}s", now)
            return err(429, "rate limit exceeded", d.reason, rl | {"Retry-After": str(max(1, round(d.retry_after)))})

        fwd = {k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP and k.lower() != header}
        fwd["X-Request-ID"] = rid
        fwd["X-Forwarded-For"] = ip
        fwd["X-Gateway-Key-Id"] = key.id
        try:
            async with httpx.AsyncClient(transport=transport, timeout=cfg.upstream_timeout_seconds) as client:
                up = await client.request(request.method, cfg.upstream + upath, params=request.url.query or None,
                                          content=body, headers=fwd)
        except httpx.TimeoutException:
            return err(504, "upstream timed out", "upstream timeout")
        except httpx.HTTPError:
            return err(502, "upstream unavailable", "upstream error")
        rec["upstream_status"] = up.status_code
        out_headers = {k: v for k, v in up.headers.items() if k.lower() not in HOP_BY_HOP | {"content-encoding"}}
        return finish(Response(up.content, status_code=up.status_code, headers=out_headers | rl))

    return app
