"""Streaming detector: per-IP event queues, windows closed on the event-time watermark, scoring, explanation.
Pure Python (no Kafka, no Mongo) so it can be tested offline. Events are read only through features.parse."""
from bisect import bisect_right
from collections import defaultdict, deque

import numpy as np

from . import features as F
from .model import score

TOP = 3


class Detector:
    def __init__(self, bundle):
        self.b = bundle
        self.events = defaultdict(deque)
        self.watermark = None  # latest event time seen
        self.last_end = None   # last window end already evaluated

    def feed(self, raw):
        e = F.parse(raw)
        if e is None:
            return False
        if self.watermark is None or e["timestamp"] > self.watermark:
            self.watermark = e["timestamp"]
        self.events[e["source_ip"]].append(e)
        return True

    def explain(self, f):
        """The TOP features furthest from the training mean, in standard deviations. Constant features are skipped."""
        out = []
        for name, mean, std in zip(F.FEATURES, self.b["mean"], self.b["std"]):
            if std < 1e-9:
                continue
            out.append({"feature": name, "value": round(f[name], 4), "normal_mean": round(mean, 4),
                        "z": round((f[name] - mean) / std, 2)})
        return sorted(out, key=lambda d: -abs(d["z"]))[:TOP]

    def tick(self, flush=False):
        """Evaluate the grid windows that the watermark has closed (flush=True: also the one it is inside).
        Only windows that contain at least one event of the IP are computed, so a long gap or a backlog stays cheap.
        Returns the anomalies found."""
        if self.watermark is None:
            return []
        step = F.STEP
        end = F.grid_end(self.watermark)
        if not flush and end > self.watermark:
            end -= step
        if self.last_end is None:
            oldest = min((e["timestamp"] for dq in self.events.values() for e in dq), default=None)
            if oldest is None:
                return []
            first = F.grid_end(oldest)
        else:
            first = self.last_end + step
        if end < first:
            return []
        n_ends = int(F.WINDOW / step)
        rows = []
        for ip, dq in self.events.items():
            evs = sorted(dq, key=lambda e: e["timestamp"])
            times = [e["timestamp"] for e in evs]
            cand = set()
            for t in times:
                w = F.grid_end(t)
                for _ in range(n_ends):  # the grid ends whose window contains t
                    cand.add(w)
                    w += step
            for w in sorted(cand):
                if w < first or w > end:
                    continue
                f = F.featurize(evs[bisect_right(times, w - F.WINDOW):bisect_right(times, w)], w)
                if f is not None:
                    rows.append((ip, w, f))
        found = []
        if rows:
            scores = score(self.b["model"], np.array([F.vector(f) for _, _, f in rows]))
            for (ip, w, f), s in zip(rows, scores):
                if float(s) > self.b["threshold"]:
                    found.append({"ip": ip, "window_end": w, "window_start": w - F.WINDOW, "score": round(float(s), 4),
                                  "threshold": round(self.b["threshold"], 4), "features": f,
                                  "top_features": self.explain(f), "model_version": self.b["version"]})
        self.last_end = end
        for ip in list(self.events):
            dq = self.events[ip]
            while dq and dq[0]["timestamp"] <= end - F.WINDOW:
                dq.popleft()
            if not dq:
                del self.events[ip]
        return found
