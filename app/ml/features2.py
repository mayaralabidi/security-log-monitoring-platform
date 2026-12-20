"""Features v2 (SCRUM-104): the six v1 features plus generic content and shape statistics.

Everything is derived from the whitelisted fields only (path, status_code, action, user, timestamp). No attack
signature is encoded: the character statistics are the same for every request. The smoothed ratios damp the
sparse windows (one 404 among 5 requests no longer reads as ratio 0.2 against a 3% normal rate).
"""
import math
from bisect import bisect_right
from collections import Counter, defaultdict
from urllib.parse import unquote

from . import features as F1
from .features import MIN_EVENTS, STEP, WINDOW, grid_end

EXTRA = ("n_events", "ratio_4xx_s", "ratio_5xx_s", "max_path_len", "max_special", "max_dots", "max_pct",
         "path_entropy", "distinct_404_paths", "users_per_failed", "peak_rate")
FEATURES = F1.FEATURES + EXTRA
PRIOR_P, PRIOR_N = 0.03, 5  # smoothing: a prior of 5 requests at the normal 3% error rate
_BENIGN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 /_-.=&?,+")


def parse(raw):
    """v1 whitelist parse, plus numbers derived from the path alone."""
    ev = F1.parse(raw)
    if ev is None:
        return None
    p = str(ev["path"])
    s = unquote(p)
    n = len(s) or 1
    ev["plen"] = len(s)
    ev["special"] = sum(c not in _BENIGN for c in s) / n
    ev["dots"] = s.count(".") / n
    ev["pct"] = p.count("%") / (len(p) or 1)
    return ev


def featurize(events, window_end):
    base = F1.featurize(events, window_end)
    if base is None:
        return None
    start = window_end - WINDOW
    ev = [e for e in events if start < e["timestamp"] <= window_end]
    n = len(ev)
    c4 = sum(1 for e in ev if 400 <= e["status_code"] < 500)
    c5 = sum(1 for e in ev if e["status_code"] >= 500)
    failed = [e for e in ev if e["action"] == "login" and e["status_code"] >= 400]
    counts = Counter(e["path"] for e in ev)
    ts = [e["timestamp"].timestamp() for e in ev]  # sorted: callers keep events in time order
    j = peak = 0
    for i, t in enumerate(ts):
        while t - ts[j] > 10:
            j += 1
        peak = max(peak, i - j + 1)
    base.update({
        "n_events": n,
        "ratio_4xx_s": (c4 + PRIOR_N * PRIOR_P) / (n + PRIOR_N),
        "ratio_5xx_s": (c5 + PRIOR_N * PRIOR_P) / (n + PRIOR_N),
        "max_path_len": max(e["plen"] for e in ev),
        "max_special": max(e["special"] for e in ev),
        "max_dots": max(e["dots"] for e in ev),
        "max_pct": max(e["pct"] for e in ev),
        "path_entropy": -sum(c / n * math.log2(c / n) for c in counts.values()),
        "distinct_404_paths": len({e["path"] for e in ev if e["status_code"] == 404}),
        "users_per_failed": (len({e["user"] for e in failed}) / len(failed)) if failed else 0.0,
        "peak_rate": peak / 10,  # events per second in the busiest 10 s: separates a burst from the same count spread over 60 s
    })
    return base


def vector(f):
    return [f[k] for k in FEATURES]


def iter_windows(events):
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
