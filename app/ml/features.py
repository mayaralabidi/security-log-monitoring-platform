"""Behaviour features per source IP over a sliding window.

Shared by training, evaluation and the live worker, so the features are identical everywhere.
Leakage guard: parse() reads only ALLOWED_FIELDS. The simulator label (attack_type), log.level
(derived from it) and event.original are never read.
"""
import json
import math
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone

ALLOWED_FIELDS = ("source_ip", "timestamp", "user", "action", "status_code", "path")
FEATURES = ("failed_logins", "distinct_users", "ratio_4xx", "ratio_5xx", "request_rate", "distinct_paths")
WINDOW = timedelta(seconds=60)
STEP = timedelta(seconds=10)
MIN_EVENTS = 5  # below this, ratios are too unstable to score


def parse(raw):
    """Keep only the whitelisted fields of one message. Returns None if the message is unusable."""
    try:
        d = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
        ev = {k: d[k] for k in ALLOWED_FIELDS}
        ts = datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ev["timestamp"] = ts
        ev["status_code"] = int(ev["status_code"])
        ev["source_ip"] = str(ev["source_ip"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return ev


def featurize(events, window_end):
    """Features of one IP over (window_end - WINDOW, window_end], or None under MIN_EVENTS."""
    start = window_end - WINDOW
    ev = [e for e in events if start < e["timestamp"] <= window_end]
    n = len(ev)
    if n < MIN_EVENTS:
        return None
    return {
        "failed_logins": sum(1 for e in ev if e["action"] == "login" and e["status_code"] >= 400),
        "distinct_users": len({e["user"] for e in ev}),
        "ratio_4xx": sum(1 for e in ev if 400 <= e["status_code"] < 500) / n,
        "ratio_5xx": sum(1 for e in ev if e["status_code"] >= 500) / n,
        "request_rate": n / WINDOW.total_seconds(),
        "distinct_paths": len({e["path"] for e in ev}),
    }


def vector(f):
    return [f[k] for k in FEATURES]


def grid_end(ts):
    s = int(STEP.total_seconds())
    return datetime.fromtimestamp(math.ceil(ts.timestamp() / s) * s, tz=timezone.utc)


def iter_windows(events):
    """Offline helper: yields (ip, window_end, features) on a fixed grid for parsed events."""
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["source_ip"]].append(e)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e["timestamp"])
        times = [e["timestamp"] for e in evs]
        end, last = grid_end(times[0]), grid_end(times[-1])
        while end <= last:
            lo, hi = bisect_right(times, end - WINDOW), bisect_right(times, end)
            f = featurize(evs[lo:hi], end)
            if f is not None:
                yield ip, end, f
            end += STEP
