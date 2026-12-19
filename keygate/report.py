"""Summarise gateway logs: per-key traffic, rejections, latency, and who is hammering the auth check."""
from __future__ import annotations

from collections import Counter, defaultdict


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    v = sorted(values)
    return v[min(len(v) - 1, int(round(0.95 * (len(v) - 1))))]


def summarise(records: list[dict]) -> dict:
    per_key: dict[str, dict] = defaultdict(lambda: {"requests": 0, "ok": 0, "rate_limited": 0, "quota": 0,
                                                    "upstream_errors": 0, "lat": [], "paths": Counter()})
    bad_auth_ips: Counter = Counter()
    statuses: Counter = Counter()
    for r in records:
        statuses[r["status"]] += 1
        if r["status"] in (401, 403) and not r.get("key_id"):
            bad_auth_ips[r["ip"]] += 1
            continue
        k = per_key[r.get("key_id") or "-"]
        k["requests"] += 1
        k["paths"][r["path"]] += 1
        if r["status"] == 429:
            k["quota" if "quota" in r.get("reason", "") else "rate_limited"] += 1
        elif r["status"] in (502, 504):
            k["upstream_errors"] += 1
        elif r["status"] < 400:
            k["ok"] += 1
        if r.get("upstream_status") is not None:
            k["lat"].append(r["latency_ms"])
    keys = []
    for key_id, k in sorted(per_key.items(), key=lambda kv: -kv[1]["requests"]):
        keys.append({"key_id": key_id, "requests": k["requests"], "ok": k["ok"], "rate_limited": k["rate_limited"],
                     "quota_exhausted": k["quota"], "upstream_errors": k["upstream_errors"],
                     "p95_latency_ms": round(_p95(k["lat"]), 1), "top_path": k["paths"].most_common(1)[0][0]})
    return {"total": len(records), "statuses": dict(sorted(statuses.items())), "keys": keys,
            "bad_auth_ips": bad_auth_ips.most_common(5)}


def to_markdown(s: dict, alerts: list[dict]) -> str:
    lines = [f"# Gateway report", "", f"{s['total']} requests. Status codes: " +
             ", ".join(f"{k}: {v}" for k, v in s["statuses"].items()), "",
             "| key | requests | ok | rate limited | quota | upstream errors | p95 ms | top path |",
             "|---|---:|---:|---:|---:|---:|---:|---|"]
    for k in s["keys"]:
        lines.append(f"| {k['key_id']} | {k['requests']} | {k['ok']} | {k['rate_limited']} | {k['quota_exhausted']} "
                     f"| {k['upstream_errors']} | {k['p95_latency_ms']} | {k['top_path']} |")
    if s["bad_auth_ips"]:
        lines += ["", "Failed or blocked requests without a valid key, by IP: " +
                  ", ".join(f"{ip} ({n})" for ip, n in s["bad_auth_ips"])]
    lines += ["", f"## Alerts ({len(alerts)})", ""]
    lines += [f"- {a['ts']} **{a['alert']}** {a['subject']}: {a['detail']}" for a in alerts] or ["- none"]
    return "\n".join(lines) + "\n"
