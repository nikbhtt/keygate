"""Request logs and alerts as JSON lines. Keys, auth headers and secret-looking query values never reach the log."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qsl, urlencode


def redact_query(query: str, names: tuple[str, ...]) -> str:
    if not query:
        return ""
    lowered = {n.lower() for n in names}
    pairs = [(k, "[REDACTED]" if k.lower() in lowered else v) for k, v in parse_qsl(query, keep_blank_values=True)]
    return urlencode(pairs, safe="[]")


class JsonlSink:
    """Appends one JSON object per line to a file; with path=None it only keeps records in memory (tests, demos)."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.records: list[dict] = []
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict) -> None:
        self.records.append(record)
        if self.path:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def read_jsonl(path) -> list[dict]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out
