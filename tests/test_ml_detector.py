import unittest
from datetime import datetime, timedelta, timezone

import numpy as np

from ml import features as F
from ml.detector import Detector

BASE = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)  # on the 10 s grid


class Stub:
    """score = failed_logins / 50, so the tests do not depend on a trained model."""
    def score_samples(self, X):
        return -np.asarray(X)[:, 0] / 50.0


BUNDLE = {"model": Stub(), "threshold": 0.5, "version": "test", "features": F.FEATURES,
          "mean": [0.1, 1.0, 0.07, 0.0, 0.18, 6.0], "std": [0.5, 0.0, 0.1, 0.01, 0.05, 1.5]}


def line(t, ip="A", action="web_request", status=200, path="/", user="u", label="normal"):
    ts = (BASE + timedelta(seconds=t)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {"timestamp": ts, "source_ip": ip, "user": user, "action": action, "status_code": status,
            "path": path, "attack_type": label}


class DetectorTests(unittest.TestCase):
    def brute(self, label="brute_force"):
        d = Detector(BUNDLE)
        for t in range(10, 60):
            d.feed(line(t, action="login", status=401, path="/login", user="admin", label=label))
        return d

    def test_brute_force_is_flagged_and_explained(self):
        found = self.brute().tick()
        self.assertEqual({a["ip"] for a in found}, {"A"})
        top = found[0]["top_features"]
        self.assertEqual(top[0]["feature"], "failed_logins")
        self.assertEqual(len(top), 3)
        self.assertNotIn("distinct_users", {t["feature"] for t in top})  # constant in training: skipped

    def test_label_does_not_change_result(self):
        a = self.brute("brute_force").tick()
        b = self.brute("normal").tick()
        self.assertEqual([(x["ip"], x["window_end"], x["score"]) for x in a],
                         [(x["ip"], x["window_end"], x["score"]) for x in b])

    def test_normal_ip_not_flagged(self):
        d = Detector(BUNDLE)
        for i, t in enumerate(range(5, 60, 5)):
            d.feed(line(t, action="login" if i == 3 else "web_request", status=401 if i == 3 else 200))
        self.assertEqual(d.tick(), [])

    def test_window_not_scored_twice(self):
        d = self.brute()
        self.assertTrue(d.tick())
        self.assertEqual(d.tick(), [])

    def test_open_window_waits_for_watermark(self):
        d = Detector(BUNDLE)
        for t in range(10, 56):
            d.feed(line(t, action="login", status=401))
        # watermark 12:00:55: the window ending 12:00:50 is closed, the one ending 12:01:00 is not
        ends = {a["window_end"] for a in d.tick()}
        self.assertEqual(max(ends), BASE + timedelta(seconds=50))
        ends = {a["window_end"] for a in d.tick(flush=True)}
        self.assertEqual(ends, {BASE + timedelta(seconds=60)})

    def test_garbage_and_eviction(self):
        d = Detector(BUNDLE)
        self.assertFalse(d.feed("not json"))
        self.assertEqual(d.tick(), [])
        for t in range(10, 20):
            d.feed(line(t, ip="C"))
        d.feed(line(1000, ip="D"))
        d.tick()
        self.assertNotIn("C", d.events)


if __name__ == "__main__":
    unittest.main()
