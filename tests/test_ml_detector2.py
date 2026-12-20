import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from ml import features as F1
from ml import features2 as F2
from ml.detector import Detector
from ml.detector2 import HybridDetector, load_bundle, make_detector, status_fields

BASE = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)  # on the 10 s grid
N = len(F2.FEATURES)


class StubRF:
    """probability = failed_logins / 50"""
    def predict_proba(self, X):
        p = np.clip(np.asarray(X)[:, 0] / 50.0, 0, 1)
        return np.column_stack([1 - p, p])


class StubIF:
    """anomaly score = request_rate (score_samples is the negative)"""
    def score_samples(self, X):
        return -np.asarray(X)[:, 4]


def bundle2(**kw):
    b = {"version": "20261218-233012", "features": list(F2.FEATURES), "rf": StubRF(), "iforest": StubIF(),
         "t_rf": 0.5, "t_if": 2.0, "trained_on": {"windows": 1000, "seeds": ["51"]},
         "mean": [0.0] * N, "std": [1.0] * N}
    b.update(kw)
    return b


def line(t, ip="A", action="web_request", status=200, path="/", user="u", label="normal"):
    ts = (BASE + timedelta(seconds=t)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {"timestamp": ts, "source_ip": ip, "user": user, "action": action, "status_code": status,
            "path": path, "attack_type": label}


def brute(det, label="brute_force"):
    for t in range(10, 60):
        det.feed(line(t, action="login", status=401, path="/login", user="admin", label=label))
    return det.tick()


class HybridTests(unittest.TestCase):
    def test_rf_detection_is_normalised_and_explained(self):
        found = brute(HybridDetector(bundle2()))
        self.assertEqual({a["ip"] for a in found}, {"A"})
        a = found[0]
        self.assertEqual(a["detected_by"], ["rf"])
        self.assertEqual(a["threshold"], 1.0)
        self.assertGreater(a["score"], 1.0)
        self.assertEqual(set(a["features"]), set(F2.FEATURES))
        self.assertEqual(len(a["top_features"]), 3)
        self.assertIn("failed_logins", {t["feature"] for t in a["top_features"]})
        self.assertEqual(a["model_version"], "20261218-233012")
        self.assertLess(a["if_score"], 2.0)

    def test_isolation_forest_alone_can_flag(self):
        d = HybridDetector(bundle2())
        for i in range(200):  # 200 requests in 10 s: request_rate 3.3 per second over the window
            d.feed(line(10 + i * 0.05, path=f"/p{i % 3}"))
        found = d.tick(flush=True)  # the watermark is inside the window, flush evaluates it
        self.assertTrue(found)
        self.assertTrue(all(a["detected_by"] == ["if"] for a in found))
        self.assertGreater(found[0]["score"], 1.0)

    def test_explanation_skips_the_smoothed_duplicates(self):
        i = F2.FEATURES.index("ratio_4xx_s")
        std = [1.0] * N
        std[i] = 0.001  # without the skip this feature would head the explanation
        found = brute(HybridDetector(bundle2(std=std)))
        names = {t["feature"] for t in found[0]["top_features"]}
        self.assertFalse(names & {"ratio_4xx_s", "ratio_5xx_s"})

    def test_quiet_traffic_is_not_flagged(self):
        d = HybridDetector(bundle2())
        for t in range(10, 60, 5):
            d.feed(line(t))
        self.assertEqual(d.tick(), [])

    def test_label_does_not_change_the_result(self):
        a = brute(HybridDetector(bundle2()), "brute_force")
        b = brute(HybridDetector(bundle2()), "normal")
        self.assertEqual(a, b)

    def test_replay_is_idempotent_per_window(self):
        found = brute(HybridDetector(bundle2()))
        keys = [(a["ip"], a["window_end"]) for a in found]
        self.assertEqual(len(keys), len(set(keys)))  # the worker upserts on exactly this key

    def test_make_detector_chooses_by_bundle(self):
        v1 = {"model": object(), "threshold": 0.5, "version": "v1", "features": F1.FEATURES,
              "mean": [0] * 6, "std": [1] * 6}
        self.assertIsInstance(make_detector(bundle2()), HybridDetector)
        d = make_detector(v1)
        self.assertIs(type(d), Detector)

    def test_status_fields(self):
        s = status_fields(bundle2())
        self.assertEqual(s["detector"], "hybrid")
        self.assertEqual(s["threshold"], 1.0)
        self.assertEqual((s["t_rf"], s["t_if"], s["train_windows"]), (0.5, 2.0, 1000))
        self.assertEqual(s["trained_at"], datetime(2026, 12, 18, 23, 30, 12, tzinfo=timezone.utc))
        self.assertEqual(s["features"], list(F2.FEATURES))
        v1 = status_fields({"version": "v1", "trained_at": "t", "threshold": 0.7, "features": F1.FEATURES, "train_windows": 5})
        self.assertEqual(set(v1), {"detector", "version", "trained_at", "threshold", "features", "train_windows"})


class LoadBundleTests(unittest.TestCase):
    def setUp(self):
        rng = np.random.default_rng(0)
        X, y = rng.random((300, N)), rng.integers(0, 2, 300)
        self.b = {"version": "20261218-233012", "features": list(F2.FEATURES), "t_rf": 0.9, "t_if": 0.7,
                  "rf": RandomForestClassifier(n_estimators=5, random_state=0).fit(X, y),
                  "iforest": IsolationForest(n_estimators=5, random_state=0).fit(X),
                  "trained_on": {"windows": 300, "seeds": ["51"]}}
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "hybrid_v2.joblib"
        joblib.dump(self.b, self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def sidecar(self, features):
        (Path(self.tmp.name) / "hybrid_v2.explain.json").write_text(
            json.dumps({"features": features, "mean": [0.5] * N, "std": [0.25] * N}), encoding="utf-8")

    def test_sidecar_is_attached_without_touching_the_bundle_file(self):
        before = self.path.read_bytes()
        self.sidecar(list(F2.FEATURES))
        b = load_bundle(self.path)
        self.assertEqual((b["mean"][0], b["std"][0]), (0.5, 0.25))
        self.assertEqual(self.path.read_bytes(), before)
        d = make_detector(b)
        self.assertIsInstance(d, HybridDetector)

    def test_sidecar_for_other_features_is_refused(self):
        self.sidecar(list(F2.FEATURES)[:-1])
        with self.assertRaises(AssertionError):
            load_bundle(self.path)

    def test_missing_sidecar_is_an_error(self):
        with self.assertRaises(FileNotFoundError):
            load_bundle(self.path)


if __name__ == "__main__":
    unittest.main()
