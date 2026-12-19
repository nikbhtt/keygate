"""Simulate a busy day against keygate with a fake upstream and a fake clock, then write logs and a report.

Keys here are demo values; the config only holds their SHA-256 hashes. Run: python examples/demo.py
"""
from __future__ import annotations

import asyncio
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from keygate.app import create_app
from keygate.config import load_config
from keygate.logs import JsonlSink
from keygate.report import summarise, to_markdown

HERE = Path(__file__).parent
ACME, BETA, OLD = "demo-acme-0001", "demo-beta-0002", "demo-old-0003"


class FakeClock:
    def __init__(self):
        self.t = 0.0
        self.start = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)

    def mono(self):
        return self.t

    def wall(self):
        return self.start + timedelta(seconds=self.t)


def make_upstream(clock: FakeClock, rng: random.Random):
    def upstream(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/slow"):
            clock.t += 5.0
            raise httpx.ReadTimeout("upstream slow", request=request)
        clock.t += rng.lognormvariate(-3.2, 0.5)  # roughly 40 ms typical, with a tail
        return httpx.Response(200, json={"path": request.url.path, "ok": True})
    return upstream


async def main(out: Path = HERE / "out", seed: int = 7) -> dict:
    rng = random.Random(seed)
    out.mkdir(parents=True, exist_ok=True)
    for f in ("requests.jsonl", "alerts.jsonl"):
        (out / f).unlink(missing_ok=True)
    clock = FakeClock()
    app = create_app(load_config(HERE / "config.json"), log=JsonlSink(out / "requests.jsonl"),
                     alerts=JsonlSink(out / "alerts.jsonl"), transport=httpx.MockTransport(make_upstream(clock, rng)),
                     clock=clock.mono, wallclock=clock.wall)

    def client(ip):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 40000)), base_url="http://gw")

    async with client("198.51.100.10") as acme, client("198.51.100.20") as beta, \
            client("203.0.113.66") as scanner, client("198.51.100.30") as old:
        for _ in range(600):  # 10 minutes of steady traffic from Acme, about 1 request per second
            clock.t += rng.uniform(0.6, 1.4)
            path = rng.choice(["/v1/orders", "/v1/orders/1042", "/v1/products", "/v1/products?sku=A7"])
            await acme.get(path, headers={"X-API-Key": ACME})
            if rng.random() < 0.01:
                await acme.get("/v1/orders/slow", headers={"X-API-Key": ACME})
        for _ in range(3):  # Beta's script retries in tight loops: bursts of 30 in two seconds
            for _ in range(30):
                clock.t += 0.07
                await beta.get("/v1/orders", headers={"X-API-Key": BETA})
            clock.t += 120
        await beta.get("/v1/products", headers={"X-API-Key": BETA})  # outside Beta's allowed routes
        await beta.get("/v1/orders", params={"api_key": BETA}, headers={"X-API-Key": BETA})  # key in URL: redacted
        for _ in range(150):  # Beta keeps going at a steady pace until the daily quota runs out
            clock.t += 2.5
            await beta.get("/v1/orders", headers={"X-API-Key": BETA})
        await old.get("/v1/orders", headers={"X-API-Key": OLD})  # revoked partner key
        for i in range(15):  # someone guessing keys from one IP
            clock.t += 1
            await scanner.get("/v1/orders", headers={"X-API-Key": f"guess-{i:04d}"})
        await scanner.get("/v1/orders", headers={"X-API-Key": ACME})  # even a valid key is refused while banned

    records = [json.loads(l) for l in (out / "requests.jsonl").read_text().splitlines()]
    alerts = [json.loads(l) for l in (out / "alerts.jsonl").read_text().splitlines()] if (out / "alerts.jsonl").exists() else []
    s = summarise(records)
    (out / "report.md").write_text(to_markdown(s, alerts), encoding="utf-8")
    return {"summary": s, "alerts": alerts}


if __name__ == "__main__":
    res = asyncio.run(main())
    print((HERE / "out" / "report.md").read_text())
