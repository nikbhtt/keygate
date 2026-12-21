# keygate

A small API-key gateway you put in front of an internal or partner API. It checks the key, enforces
per-key rate limits and daily quotas, only lets allowlisted routes through, proxies the request to the
upstream, and writes a log line for every request that never contains a key. Repeated bad keys from one IP
get that IP blocked for a while, and it raises alerts when a client keeps hitting its limits.

Built for the common case of "we exposed an API to a few partners or a mobile app and need keys, limits and
an audit trail, without buying an API management platform".

## What it does

| Concern | How keygate handles it |
| --- | --- |
| Key storage | The config holds only SHA-256 hashes. `keygate new-key` prints the key once for the client. Lookups use a constant-time compare |
| Revocation | `"enabled": false` on a key; takes effect on reload |
| Rate limits | Token bucket per key: `rate_per_minute` refill and `burst` size per plan. 429 with `Retry-After` and `X-RateLimit-*` headers |
| Quotas | Optional `daily_quota` per plan (UTC day), separate from the bucket |
| Routes | Allowlist by path prefix and method, plus optional per-key prefixes (a trial key can be limited to `/v1/orders`) |
| Key guessing | N failed keys from one IP inside a window blocks that IP for `ban_seconds`, even if it later sends a valid key |
| Upstream | Key header is stripped before forwarding; `X-Request-ID`, `X-Forwarded-For` and `X-Gateway-Key-Id` are added; hop-by-hop headers removed; timeouts give 504, connection errors 502 |
| Request size | `max_body_bytes`, 413 above it |
| Logs | JSON lines: time, request id, IP, key id, method, path, query (secret-looking params such as `api_key` or `token` redacted), status, upstream status, latency, reason |
| Alerts | JSON lines for `auth_failures`, `rate_limited` (at most once per key per window) and `quota_exhausted` (once per key per day) |
| Report | `keygate report` gives per-key traffic, rejections, upstream errors, p95 latency and the IPs failing auth |

## Quick start

```bash
pip install -e ".[dev,serve]"
keygate new-key                 # give "key" to the client, put "key_sha256" in config.json
keygate serve --config examples/config.json --log logs/requests.jsonl --alerts logs/alerts.jsonl
curl -H "X-API-Key: <key>" http://127.0.0.1:8080/v1/orders
keygate report logs/requests.jsonl --alerts logs/alerts.jsonl
```

## Demo

`python examples/demo.py` simulates a day against a fake upstream with a fake clock: one partner with steady
traffic, a trial client whose script retries in tight loops, a revoked partner key, and one IP guessing keys.
Real output:

```
869 requests. Status codes: 200: 700, 401: 11, 403: 6, 404: 1, 429: 141, 504: 10

| key | requests | ok | rate limited | quota | upstream errors | p95 ms | top path |
|---|---:|---:|---:|---:|---:|---:|---|
| acme-prod | 610 | 600 | 0 | 0 | 10 | 88.6 | /v1/products |
| beta-trial | 242 | 100 | 72 | 69 | 0 | 101.4 | /v1/orders |

Failed or blocked requests without a valid key, by IP: 203.0.113.66 (16), 198.51.100.30 (1)

## Alerts (5)

- 2026-12-18T09:11:14+00:00 rate_limited beta-trial: Beta Labs hit the rate limit 20 times in 60s
- 2026-12-18T09:13:16+00:00 rate_limited beta-trial: Beta Labs hit the rate limit 20 times in 60s
- 2026-12-18T09:15:19+00:00 rate_limited beta-trial: Beta Labs hit the rate limit 20 times in 60s
- 2026-12-18T09:20:48+00:00 quota_exhausted beta-trial: Beta Labs used the whole daily quota
- 2026-12-18T09:23:48+00:00 auth_failures 203.0.113.66: 10 failed API key attempts in 60s; blocked for 300s
```

The steady partner never hits a limit; the trial client is held to its plan and its quota; the key guesser
is blocked after 10 tries and stays blocked even when it switches to a valid key. Not one API key appears in
the request log (a test checks this).

## Config

```json
{
  "upstream": "https://orders.internal.example",
  "header": "X-API-Key",
  "plans": {
    "free": {"rate_per_minute": 30, "burst": 5, "daily_quota": 100},
    "pro":  {"rate_per_minute": 120, "burst": 20, "daily_quota": null}
  },
  "keys": [
    {"id": "acme-prod", "owner": "Acme Retail", "key_sha256": "<sha256>", "plan": "pro"},
    {"id": "beta-trial", "owner": "Beta Labs", "key_sha256": "<sha256>", "plan": "free", "routes": ["/v1/orders"]}
  ],
  "routes": [{"prefix": "/v1/orders", "methods": ["GET", "POST"]}, {"prefix": "/v1/products", "methods": ["GET"]}],
  "max_body_bytes": 65536,
  "alerts": {"auth_failures": 10, "auth_window_seconds": 60, "ban_seconds": 300, "rate_limited_alert_after": 20}
}
```

A config with a plaintext key in `key_sha256` is rejected at load time.

## Security fixes

* **21 Dec 2026, route allowlist bypass with dot segments.** The allowlist compared the path as received,
  but httpx removes dot segments when it builds the upstream URL, so a key limited to `/v1/orders` could
  request `/v1/orders/%2e%2e/admin` and reach `/v1/admin`. Paths with dot segments, empty segments,
  backslashes or control characters (also after one more round of percent-decoding) are now refused with
  400 before the allowlist check. Reported privately by an outside researcher; thank you.

## Tests

`pytest -q` runs 20 test cases: key generation and config validation, token bucket burst and refill, daily quota
roll-over, proxying without leaking the key upstream, 401 for missing, wrong and revoked keys, route allowlists
per method and per key, 429 with `Retry-After` and a single alert, IP blocking and its expiry, body size and
upstream 502/504, query redaction in logs, the report, the full demo day end to end, and path traversal
attempts (`..`, `%2e%2e`, double-encoded and backslash forms) that must never reach the upstream.

## Limits

* Counters live in memory, so they are per process. For several gateway instances, move the buckets,
  quotas and ban list to Redis.
* Put TLS in front (a load balancer or reverse proxy). If that proxy sets `X-Forwarded-For`, run uvicorn
  with trusted proxy settings so the client IP used for blocking is the real one.
* Keys sent in a query string are redacted in the log but still forwarded upstream; prefer the header.

MIT licence.
