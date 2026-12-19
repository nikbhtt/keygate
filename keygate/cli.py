"""keygate new-key | hash-key | serve | report"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import hash_key, load_config, new_key
from .logs import read_jsonl
from .report import summarise, to_markdown


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="keygate", description="API-key gateway with rate limits, quotas and abuse alerts.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    nk = sub.add_parser("new-key", help="generate a key; prints the key once and the hash for the config")
    nk.add_argument("--prefix", default="kg")
    sub.add_parser("hash-key", help="read a key from stdin and print its SHA-256")
    sv = sub.add_parser("serve")
    sv.add_argument("--config", required=True)
    sv.add_argument("--log", default="logs/requests.jsonl")
    sv.add_argument("--alerts", default="logs/alerts.jsonl")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8080)
    rp = sub.add_parser("report")
    rp.add_argument("log")
    rp.add_argument("--alerts")
    rp.add_argument("--format", choices=["markdown", "json"], default="markdown")
    a = p.parse_args(argv)

    if a.cmd == "new-key":
        key, h = new_key(a.prefix)
        print(json.dumps({"key": key, "key_sha256": h}, indent=2))
        print("Give the key to the client once. Store only key_sha256 in the config.", file=sys.stderr)
    elif a.cmd == "hash-key":
        print(hash_key(sys.stdin.readline().strip()))
    elif a.cmd == "serve":
        try:
            import uvicorn
        except ImportError:
            print("serve needs uvicorn: pip install 'keygate[serve]'", file=sys.stderr)
            return 2
        from .app import create_app
        from .logs import JsonlSink
        app = create_app(load_config(a.config), log=JsonlSink(a.log), alerts=JsonlSink(a.alerts))
        uvicorn.run(app, host=a.host, port=a.port, proxy_headers=False)
    else:
        s = summarise(read_jsonl(a.log))
        alerts = read_jsonl(a.alerts) if a.alerts and Path(a.alerts).exists() else []
        print(json.dumps(s | {"alerts": alerts}, indent=2) if a.format == "json" else to_markdown(s, alerts), end="")
    return 0
