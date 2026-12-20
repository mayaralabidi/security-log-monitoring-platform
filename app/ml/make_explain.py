"""Write the explanation statistics of a hybrid model: mean and standard deviation of every v2 feature over the normal
windows of the development seeds. Saved next to the model as <name>.explain.json, so the frozen bundle stays untouched.
Run from app/:  python -m ml.make_explain --seeds 51 52 53 54 55 --data ../simulator/output/ml2 --prefix v2dev
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np

from . import diagnose2 as D2
from . import features2 as F2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="ml/models/hybrid_v2.joblib")
    ap.add_argument("--seeds", nargs="+", required=True)
    ap.add_argument("--data", default="../simulator/output/ml2")
    ap.add_argument("--prefix", default="v2dev")
    a = ap.parse_args()
    b = joblib.load(a.model)
    assert b["features"] == list(F2.FEATURES), "model features differ from features2"
    X = []
    for sd in a.seeds:
        d = D2.load(a.data, a.prefix, sd)
        X.append(d["X"][d["fam"] == "normal"])
    X = np.vstack(X)
    out = Path(a.model).with_suffix(".explain.json")
    out.write_text(json.dumps({"features": list(F2.FEATURES), "mean": X.mean(axis=0).tolist(), "std": X.std(axis=0).tolist(),
                               "from": {"prefix": a.prefix, "seeds": a.seeds, "windows": int(len(X))}}), encoding="utf-8")
    print("wrote", out, "from", len(X), "normal windows")


if __name__ == "__main__":
    main()
