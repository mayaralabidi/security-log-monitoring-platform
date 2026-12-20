"""Train the v2 hybrid on the development seeds and save one versioned bundle.

Random Forest (supervised, known behaviours and request content) + Isolation Forest (unsupervised, trained on normal
windows only, novelty). Thresholds are left empty here: calibrate.py sets them on separate normal-only data.
Run from app/:  python -m ml.train2 --seeds 51 52 53 54 55 --data ../simulator/output/ml2 --prefix v2dev
"""
import argparse
import datetime
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from . import diagnose2 as D2
from . import features2 as F2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", nargs="+", required=True)
    ap.add_argument("--data", default="../simulator/output/ml2")
    ap.add_argument("--prefix", default="v2dev")
    ap.add_argument("--out", default="ml/models/hybrid_v2.joblib")
    ap.add_argument("--trees", type=int, default=200)
    ap.add_argument("--sub", type=int, default=4)
    a = ap.parse_args()
    D = {sd: D2.load(a.data, a.prefix, sd) for sd in a.seeds}
    X, fam = np.vstack([d["X"] for d in D.values()]), np.concatenate([d["fam"] for d in D.values()])
    rf = D2.fit(X, (fam != "normal").astype(int), a.trees, a.sub)
    iso = IsolationForest(n_estimators=300, max_samples=512, random_state=0).fit(X[fam == "normal"])
    bundle = {"version": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S"),
              "features": list(F2.FEATURES), "rf": rf, "iforest": iso, "t_rf": None, "t_if": None,
              "trained_on": {"prefix": a.prefix, "seeds": a.seeds, "windows": int(len(X)), "attack_windows": int((fam != "normal").sum())}}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, a.out)
    print("saved", a.out, "version", bundle["version"], bundle["trained_on"])


if __name__ == "__main__":
    main()
