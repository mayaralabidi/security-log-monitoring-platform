"""Diagnostic: window-level AUC of the model and of each feature alone, attack windows vs normal windows."""
import json
import joblib, numpy as np
from sklearn.metrics import roc_auc_score
from . import features as F
from .model import load_events, score

b = joblib.load("ml/models/iforest.joblib")
X = {}
for sd in (21, 22, 23, 24, 25):
    base = f"../simulator/output/ml/eval{sd}"
    truth = {t["ip"]: t["attack_type"] for t in map(json.loads, open(base + ".truth.jsonl"))}
    for ip, _, f in F.iter_windows(load_events(base + ".jsonl")):
        X.setdefault(truth.get(ip, "normal"), []).append(F.vector(f))
X = {k: np.array(v) for k, v in X.items()}
N = X["normal"]
print("windows:", {k: len(v) for k, v in X.items()})
for typ in ("brute_force", "sqli"):
    A = X[typ]
    y = [1] * len(A) + [0] * len(N)
    print(f"\n{typ}: model window AUC {roc_auc_score(y, np.r_[score(b['model'], A), score(b['model'], N)]):.3f}")
    for j, name in enumerate(F.FEATURES):
        auc = roc_auc_score(y, np.r_[A[:, j], N[:, j]])
        print(f"  {name:15s} alone AUC {auc:.3f}   median attack {np.median(A[:, j]):.2f}   median normal {np.median(N[:, j]):.2f}")
