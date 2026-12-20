"""The v2 hybrid detector: Random Forest and Isolation Forest on the v2 features, one window above either threshold.

A window is flagged when the RF probability exceeds t_rf or the Isolation Forest score exceeds t_if, exactly as in
the one-shot evaluation. The stored score is normalised so that the Anomalies tab keeps working: the larger of
rf / t_rf and iforest / t_if, with threshold 1.0. rf_score, if_score and detected_by are stored as well.
The frozen model bundle is never modified: the explanation statistics live in a sidecar file next to it.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np

from . import features2 as F2
from .detector import Detector
from .model import score


class HybridDetector(Detector):
    features = F2
    SKIP = ("ratio_4xx_s", "ratio_5xx_s")  # a smoothed ratio repeats the raw one

    def _flag(self, rows):
        b = self.b
        X = np.array([F2.vector(f) for _, _, f in rows])
        p = b["rf"].predict_proba(X)[:, 1]
        s = score(b["iforest"], X)
        found = []
        for (ip, w, f), pi, si in zip(rows, p, s):
            pi, si = float(pi), float(si)
            hit = [n for n, h in (("rf", pi > b["t_rf"]), ("if", si > b["t_if"])) if h]
            if hit:
                found.append({"ip": ip, "window_end": w, "window_start": w - F2.WINDOW,
                              "score": round(max(pi / b["t_rf"], si / b["t_if"]), 4), "threshold": 1.0,
                              "rf_score": round(pi, 4), "if_score": round(si, 4), "detected_by": hit,
                              "features": f, "top_features": self.explain(f), "model_version": b["version"]})
        return found


def load_bundle(path):
    """Load a model bundle. A hybrid bundle also needs <name>.explain.json (python -m ml.make_explain)."""
    b = joblib.load(path)
    if "rf" in b:
        with open(Path(path).with_suffix(".explain.json"), encoding="utf-8") as fh:
            ex = json.load(fh)
        assert ex["features"] == list(b["features"]), "explanation file was made for other features"
        b["mean"], b["std"] = ex["mean"], ex["std"]
    return b


def make_detector(bundle):
    return HybridDetector(bundle) if "rf" in bundle else Detector(bundle)


def status_fields(bundle):
    """What the worker publishes about its model (Flask cannot load it)."""
    if "rf" in bundle:
        return {"detector": "hybrid", "version": bundle["version"],
                "trained_at": datetime.strptime(bundle["version"], "%Y%m%d-%H%M%S").replace(tzinfo=timezone.utc),
                "threshold": 1.0, "t_rf": bundle["t_rf"], "t_if": bundle["t_if"],
                "features": list(bundle["features"]), "train_windows": bundle["trained_on"]["windows"]}
    return {"detector": "iforest", "version": bundle["version"], "trained_at": bundle["trained_at"],
            "threshold": bundle["threshold"], "features": list(bundle["features"]),
            "train_windows": bundle["train_windows"]}
