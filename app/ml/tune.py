"""Pick the threshold quantile and persistence K on the tuning seeds (31-35), never on the evaluation seeds."""
import json
import joblib, numpy as np
from . import features as F
from .model import load_events, score

b = joblib.load("ml/models/iforest.joblib")
base = "../simulator/output/ml"
val = score(b["model"], np.array([F.vector(f) for _, _, f in F.iter_windows(load_events(f"{base}/val.jsonl"))]))
per_ip = []
for sd in (31, 32, 33, 34, 35):
    p = f"{base}/tune{sd}"
    truth = {t["ip"]: t["attack_type"] for t in map(json.loads, open(p + ".truth.jsonl"))}
    rows = list(F.iter_windows(load_events(p + ".jsonl")))
    s = score(b["model"], np.array([F.vector(f) for _, _, f in rows]))
    d = {}
    for (ip, _, _), v in zip(rows, s):
        d.setdefault(ip, []).append(v)
    per_ip += [(truth.get(ip, "normal"), np.array(v)) for ip, v in d.items()]
groups = {t: [v for k, v in per_ip if k == t] for t in ("brute_force", "sqli", "normal")}
print({t: len(v) for t, v in groups.items()}, "attackers seen by the model / normal IPs")
print(f"{'quantile':>9} {'thr':>6} {'K':>2} | {'brute':>5} {'sqli':>5} {'FP':>3} | {'prec':>5} {'recall':>6} {'F1':>5}")
for q in (0.99, 0.999, 0.9999, 1.0):
    thr = np.quantile(val, q)
    for K in (1, 2, 3, 5):
        hit = lambda vs: sum(int((v > thr).sum() >= K) for v in vs)
        bf, sq, fp = hit(groups["brute_force"]), hit(groups["sqli"]), hit(groups["normal"])
        tp, pos = bf + sq, len(groups["brute_force"]) + len(groups["sqli"])
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / pos
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        print(f"{q:>9} {thr:>6.4f} {K:>2} | {bf:>5} {sq:>5} {fp:>3} | {p:>5.3f} {r:>6.3f} {f1:>5.3f}")
