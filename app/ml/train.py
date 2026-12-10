"""Train on normal traffic, set the threshold on a different normal seed, save a versioned bundle."""
import argparse, json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn

from . import features as F
from .model import fit, load_events, score


def matrix(path):
    return np.array([F.vector(f) for _, _, f in F.iter_windows(load_events(path))])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--validation", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--quantile", type=float, default=1.0, help="1.0 = max validation score")
    a = ap.parse_args()
    Xt, Xv = matrix(a.train), matrix(a.validation)
    model = fit(Xt, a.seed)
    st, sv = score(model, Xt), score(model, Xv)
    now = datetime.now(timezone.utc)
    bundle = {"model": model, "features": F.FEATURES, "threshold": float(np.quantile(sv, a.quantile)),
              "mean": Xt.mean(axis=0).tolist(), "std": Xt.std(axis=0).tolist(),
              "version": now.strftime("%Y%m%d-%H%M%S"), "trained_at": now.isoformat(), "sklearn": sklearn.__version__,
              "train_windows": int(len(Xt)), "validation_windows": int(len(Xv)), "seed": a.seed}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, a.out)
    q = lambda s: {k: round(float(np.quantile(s, v)), 4) for k, v in (("p50", .5), ("p99", .99), ("max", 1.0))}
    print(json.dumps({k: v for k, v in bundle.items() if k not in ("model", "mean", "std")}))
    print("train scores", q(st), "| validation scores", q(sv))


if __name__ == "__main__":
    main()
