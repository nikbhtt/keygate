"""Token buckets per key, daily quotas, and a sliding-window counter for failed auth by IP."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass
class Decision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: float = 0.0
    reason: str = ""


class TokenBucket:
    def __init__(self, rate_per_minute: float, burst: int, now: float):
        self.rate = rate_per_minute / 60.0
        self.capacity = burst
        self.tokens = float(burst)
        self.updated = now

    def take(self, now: float) -> tuple[bool, float]:
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
        self.updated = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True, 0.0
        return False, (1 - self.tokens) / self.rate if self.rate else float("inf")


class Limiter:
    """In-process limits. One gateway instance; for several instances put the counters in Redis."""

    def __init__(self, plans):
        self.plans = plans
        self.buckets: dict[str, TokenBucket] = {}
        self.daily: dict[tuple[str, str], int] = defaultdict(int)

    def check(self, key_id: str, plan_name: str, now: float, day: str) -> Decision:
        plan = self.plans[plan_name]
        if plan.daily_quota is not None and self.daily[(key_id, day)] >= plan.daily_quota:
            return Decision(False, plan.burst, 0, retry_after=0.0, reason="daily quota exhausted")
        b = self.buckets.get(key_id)
        if b is None:
            b = self.buckets[key_id] = TokenBucket(plan.rate_per_minute, plan.burst, now)
        ok, wait = b.take(now)
        if not ok:
            return Decision(False, plan.burst, 0, retry_after=wait, reason="rate limit")
        self.daily[(key_id, day)] += 1
        return Decision(True, plan.burst, int(b.tokens))


class WindowCounter:
    """Counts events per subject inside a sliding window (used for failed auth per IP and 429s per key)."""

    def __init__(self, window_seconds: float):
        self.window = window_seconds
        self.events: dict[str, deque] = defaultdict(deque)

    def add(self, subject: str, now: float) -> int:
        q = self.events[subject]
        q.append(now)
        while q and q[0] <= now - self.window:
            q.popleft()
        return len(q)
