"""Gateway configuration: upstream, plans, API keys (stored only as SHA-256 hashes), routes and alert thresholds."""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def new_key(prefix: str = "kg") -> tuple[str, str]:
    """Return (plaintext key to hand to the client once, hash to put in the config)."""
    key = f"{prefix}_{secrets.token_urlsafe(32)}"
    return key, hash_key(key)


@dataclass(frozen=True)
class Plan:
    name: str
    rate_per_minute: float  # steady refill rate
    burst: int  # bucket size: how many requests can arrive at once
    daily_quota: int | None = None  # None = unlimited


@dataclass(frozen=True)
class ApiKey:
    id: str
    owner: str
    key_sha256: str
    plan: str
    enabled: bool = True
    routes: tuple[str, ...] = ()  # optional per-key path prefixes; empty = all allowed routes


@dataclass(frozen=True)
class Route:
    prefix: str
    methods: tuple[str, ...] = ("GET",)


@dataclass
class Alerts:
    auth_failures: int = 10  # failed key attempts from one IP ...
    auth_window_seconds: int = 60  # ... within this window ...
    ban_seconds: int = 300  # ... block that IP for this long
    rate_limited_alert_after: int = 20  # 429s for one key within the window before alerting


@dataclass
class Config:
    upstream: str
    plans: dict[str, Plan]
    keys: list[ApiKey]
    routes: list[Route]
    header: str = "X-API-Key"
    max_body_bytes: int = 1_000_000
    upstream_timeout_seconds: float = 10.0
    alerts: Alerts = field(default_factory=Alerts)
    redact_query_params: tuple[str, ...] = ("api_key", "apikey", "key", "token", "access_token", "password")

    def __post_init__(self):
        for k in self.keys:
            if k.plan not in self.plans:
                raise ValueError(f"key {k.id}: unknown plan {k.plan!r}")
            if len(k.key_sha256) != 64 or any(c not in "0123456789abcdef" for c in k.key_sha256):
                raise ValueError(f"key {k.id}: key_sha256 must be a lowercase hex SHA-256 (never the key itself)")
        ids = [k.id for k in self.keys]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate key ids")


def load_config(path) -> Config:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    plans = {n: Plan(n, float(p["rate_per_minute"]), int(p["burst"]), p.get("daily_quota")) for n, p in d["plans"].items()}
    keys = [ApiKey(k["id"], k["owner"], k["key_sha256"].lower(), k["plan"], k.get("enabled", True),
                   tuple(k.get("routes", ()))) for k in d["keys"]]
    routes = [Route(r["prefix"], tuple(m.upper() for m in r.get("methods", ["GET"]))) for r in d["routes"]]
    extra = {k: d[k] for k in ("header", "max_body_bytes", "upstream_timeout_seconds") if k in d}
    if "redact_query_params" in d:
        extra["redact_query_params"] = tuple(d["redact_query_params"])
    return Config(d["upstream"].rstrip("/"), plans, keys, routes, alerts=Alerts(**d.get("alerts", {})), **extra)
