import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from keygate.app import create_app
from keygate.cli import main
from keygate.config import Alerts, ApiKey, Config, Plan, Route, hash_key, load_config, new_key
from keygate.limiter import Limiter, TokenBucket
from keygate.logs import JsonlSink, redact_query
from keygate.report import summarise

EX = Path(__file__).resolve().parent.parent / "examples"
KEY, KEY2 = "test-key-aaaa", "test-key-bbbb"


class Clock:
    t = 0.0

    def mono(self):
        return self.t

    def wall(self):
        return datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)


def make(plan=Plan("p", 60, 3, None), alerts=Alerts(auth_failures=3, auth_window_seconds=60, ban_seconds=100,
                                                     rate_limited_alert_after=2), upstream=None, **kw):
    cfg = Config("http://up.example", {"p": plan},
                 [ApiKey("k1", "Client One", hash_key(KEY), "p"),
                  ApiKey("k2", "Client Two", hash_key(KEY2), "p", routes=("/v1/orders",)),
                  ApiKey("off", "Revoked", hash_key("revoked-key"), "p", enabled=False)],
                 [Route("/v1/orders", ("GET", "POST")), Route("/v1/products", ("GET",))], alerts=alerts, **kw)
    seen = []

    def default_upstream(req):
        seen.append(req)
        return httpx.Response(200, json={"ok": True}, headers={"Connection": "close", "X-Up": "1"})

    clock = Clock()
    app = create_app(cfg, transport=httpx.MockTransport(upstream or default_upstream), clock=clock.mono,
                     wallclock=clock.wall)
    return app, clock, seen


def call(app, *reqs, ip="192.0.2.1"):
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 1234)),
                                     base_url="http://gw") as c:
            return [await c.request(m, p, **kw) for m, p, kw in reqs]
    return asyncio.run(go())


def get(path, key=KEY, **kw):
    return ("GET", path, {"headers": {"X-API-Key": key}} | kw)


def test_new_key_is_random_and_config_rejects_plaintext_keys():
    k1, h1 = new_key()
    k2, _ = new_key()
    assert k1 != k2 and hash_key(k1) == h1 and k1.startswith("kg_")
    with pytest.raises(ValueError, match="SHA-256"):
        Config("http://u", {"p": Plan("p", 1, 1)}, [ApiKey("a", "o", "my-plain-key", "p")], [])
    cfg = load_config(EX / "config.json")
    assert cfg.plans["free"].daily_quota == 100 and cfg.keys[1].routes == ("/v1/orders",)


def test_token_bucket_allows_burst_then_refills_at_rate():
    b = TokenBucket(rate_per_minute=60, burst=3, now=0)
    assert [b.take(0)[0] for _ in range(4)] == [True, True, True, False]
    ok, wait = b.take(0)
    assert not ok and wait == pytest.approx(1.0)
    assert b.take(1.0)[0] is True and b.take(1.0)[0] is False


def test_daily_quota_is_separate_from_the_bucket():
    lim = Limiter({"p": Plan("p", 6000, 100, daily_quota=2)})
    assert [lim.check("k", "p", 0, "2026-12-18").allowed for _ in range(3)] == [True, True, False]
    assert lim.check("k", "p", 0, "2026-12-18").reason == "daily quota exhausted"
    assert lim.check("k", "p", 0, "2026-12-19").allowed  # new day, new quota


def test_valid_key_is_proxied_without_leaking_the_key_upstream():
    app, _, seen = make()
    (r,) = call(app, get("/v1/orders/7", params={"status": "open"}, headers={"X-API-Key": KEY, "X-Trace": "t1"}))
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert r.headers["X-RateLimit-Limit"] == "3" and r.headers["X-Up"] == "1" and r.headers["X-Request-ID"]
    up = seen[0]
    assert str(up.url) == "http://up.example/v1/orders/7?status=open"
    assert "x-api-key" not in {k.lower() for k in up.headers}
    assert up.headers["X-Gateway-Key-Id"] == "k1" and up.headers["X-Trace"] == "t1"
    assert up.headers["X-Forwarded-For"] == "192.0.2.1"


def test_missing_wrong_and_revoked_keys_get_401_and_are_logged_without_the_key():
    app, _, seen = make()
    rs = call(app, ("GET", "/v1/orders", {}), get("/v1/orders", key="nope"), get("/v1/orders", key="revoked-key"))
    assert [r.status_code for r in rs] == [401, 401, 401]
    assert seen == []
    text = json.dumps(app.state.log.records)
    assert "nope" not in text and "revoked-key" not in text
    assert [r["reason"] for r in app.state.log.records] == ["bad key", "bad key", "disabled key"]


def test_routes_are_allowlisted_per_method_and_per_key():
    app, _, seen = make()
    rs = call(app, get("/admin"), ("DELETE", "/v1/orders/1", {"headers": {"X-API-Key": KEY}}),
              get("/v1/orderstatus"), get("/v1/products", key=KEY2), get("/v1/products"))
    assert [r.status_code for r in rs] == [404, 404, 404, 404, 200]
    assert len(seen) == 1


def test_rate_limit_returns_429_with_retry_after_and_raises_an_alert_once():
    app, clock, seen = make()
    rs = call(app, *[get("/v1/orders")] * 6)
    assert [r.status_code for r in rs] == [200, 200, 200, 429, 429, 429]
    assert rs[3].headers["Retry-After"] == "1" and rs[3].headers["X-RateLimit-Remaining"] == "0"
    alerts = app.state.alerts.records
    assert len(alerts) == 1 and alerts[0]["alert"] == "rate_limited" and alerts[0]["subject"] == "k1"
    clock.t = 1.0
    assert call(app, get("/v1/orders"))[0].status_code == 200  # one token refilled after a second
    assert len(seen) == 4


def test_repeated_bad_keys_ban_the_ip_even_for_a_valid_key_then_expire():
    app, clock, _ = make()
    rs = call(app, *[get("/v1/orders", key=f"guess{i}") for i in range(3)], get("/v1/orders"), ip="203.0.113.5")
    assert [r.status_code for r in rs] == [401, 401, 401, 403]
    assert int(rs[3].headers["Retry-After"]) == 101
    assert app.state.alerts.records[0]["alert"] == "auth_failures"
    assert call(app, get("/v1/orders"), ip="192.0.2.50")[0].status_code == 200  # other IPs unaffected
    clock.t = 101
    assert call(app, get("/v1/orders"), ip="203.0.113.5")[0].status_code == 200


def test_body_size_limit_and_upstream_failures():
    def flaky(req):
        if req.url.path.endswith("/slow"):
            raise httpx.ReadTimeout("slow", request=req)
        raise httpx.ConnectError("down", request=req)

    app, _, _ = make(plan=Plan("p", 600, 50), upstream=flaky, max_body_bytes=10)
    rs = call(app, ("POST", "/v1/orders", {"headers": {"X-API-Key": KEY}, "content": b"x" * 11}),
              get("/v1/orders/slow"), get("/v1/orders"))
    assert [r.status_code for r in rs] == [413, 504, 502]


def test_secrets_in_query_strings_are_redacted_in_logs():
    assert redact_query("sku=A1&api_key=abc&Token=xyz", ("api_key", "token")) == \
        "sku=A1&api_key=[REDACTED]&Token=[REDACTED]"
    app, _, _ = make()
    call(app, get("/v1/orders", params={"api_key": "leaked-secret", "page": "2"}))
    rec = app.state.log.records[0]
    assert rec["query"] == "page=2&api_key=[REDACTED]" or rec["query"] == "api_key=[REDACTED]&page=2"
    assert "leaked-secret" not in json.dumps(rec)


def test_report_summarises_keys_rejections_and_bad_ips(tmp_path):
    log = JsonlSink(tmp_path / "r.jsonl")
    base = {"ts": "t", "request_id": "x", "method": "GET", "query": "", "reason": ""}
    for status, key, ip, up, lat, reason in [(200, "k1", "a", 200, 10, ""), (200, "k1", "a", 200, 30, ""),
                                             (429, "k1", "a", None, 0, "rate limit"),
                                             (429, "k2", "b", None, 0, "daily quota exhausted"),
                                             (504, "k2", "b", None, 5000, "upstream timeout"),
                                             (401, None, "c", None, 0, "bad key"), (403, None, "c", None, 0, "")]:
        log.write(base | {"status": status, "key_id": key, "ip": ip, "path": "/v1/orders", "upstream_status": up,
                          "latency_ms": lat, "reason": reason})
    s = summarise(log.records)
    k1, k2 = s["keys"]
    assert (k1["key_id"], k1["ok"], k1["rate_limited"], k1["p95_latency_ms"]) == ("k1", 2, 1, 30)
    assert (k2["quota_exhausted"], k2["upstream_errors"]) == (1, 1)
    assert s["bad_auth_ips"] == [("c", 2)]
    assert main(["report", str(tmp_path / "r.jsonl")]) == 0


def test_demo_day_end_to_end(tmp_path, capsys):
    import sys
    sys.path.insert(0, str(EX))
    import demo

    res = asyncio.run(demo.main(tmp_path))
    s, alerts = res["summary"], res["alerts"]
    keys = {k["key_id"]: k for k in s["keys"]}
    assert keys["acme-prod"]["rate_limited"] == 0 and keys["acme-prod"]["ok"] == 600
    assert keys["beta-trial"]["ok"] == 100 and keys["beta-trial"]["quota_exhausted"] > 0
    assert {a["alert"] for a in alerts} == {"rate_limited", "quota_exhausted", "auth_failures"}
    assert sum(a["alert"] == "quota_exhausted" for a in alerts) == 1
    raw = (tmp_path / "requests.jsonl").read_text()
    assert "demo-" not in raw  # no API key ever reaches the log
    assert "# Gateway report" in (tmp_path / "report.md").read_text()


@pytest.mark.parametrize("path", ["/v1/orders/%2e%2e/admin/keys", "/v1/orders/..%2fadmin", "/v1/orders/.%2E/admin",
                                  "/v1/orders/%252e%252e/admin", "/v1/orders/%2e/x", "/v1/orders//x",
                                  "/v1/orders/%5c..%5cadmin"])
def test_dot_segments_cannot_escape_route_allowlist(path):
    # reported 21 Dec 2026: the prefix check saw /v1/orders/../admin, httpx then sent /v1/admin upstream
    app, _, seen = make()
    (r,) = call(app, get(path, key=KEY2))
    assert r.status_code == 400 and r.json()["error"] == "invalid path"
    assert seen == []


def test_normal_nested_paths_still_proxied():
    app, _, seen = make()
    r1, r2 = call(app, get("/v1/orders/123/items/", key=KEY2), get("/v1/orders/a.b..c", key=KEY2))
    assert r1.status_code == 200 and r2.status_code == 200
    assert [s.url.path for s in seen] == ["/v1/orders/123/items/", "/v1/orders/a.b..c"]
