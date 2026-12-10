"""Sweep MIN_EVENTS (retrain each time), threshold quantile and persistence K on tuning seeds 31-35 only."""
import json
import numpy as np
from . import features as F
from .model import fit, load_events, score

base = "../simulator/output/ml"
train_ev = load_events(f"{base}/train.jsonl")
val_ev = load_events(f"{base}/val.jsonl")
tune = []
for sd in (31, 32, 33, 34, 35):
    p = f"{base}/tune{sd}"
    truth = {t["ip"]: t["attack_type"] for t in map(json.loads, open(p + ".truth.jsonl"))}
    tune.append((load_events(p + ".jsonl"), truth))
episodes = {"brute_force": 0, "sqli": 0}
for _, truth in tune:
    for t in truth.values():
        if t in episodes:
            episodes[t] += 1
print("episodes on tuning seeds:", episodes)


def mat(evs):
    return np.array([F.vector(f) for _, _, f in F.iter_windows(evs)])


for m in (5, 10, 15, 20):
    F.MIN_EVENTS = m
    model = fit(mat(train_ev), 0)
    val = score(model, mat(val_ev))
    groups = {"brute_force": [], "sqli": [], "normal": []}
    for evs, truth in tune:
        rows = list(F.iter_windows(evs))
        s = score(model, np.array([F.vector(f) for _, _, f in rows]))
        d = {}
        for (ip, _, _), v in zip(rows, s):
            d.setdefault(ip, []).append(v)
        for ip, v in d.items():
            typ = truth.get(ip, "normal")
            if typ in groups:
                groups[typ].append(np.array(v))
    print(f"\nMIN_EVENTS={m}: seen brute {len(groups['brute_force'])}/{episodes['brute_force']}, "
          f"sqli {len(groups['sqli'])}/{episodes['sqli']}, normal IPs {len(groups['normal'])}, val windows {len(val)}")
    print(f"{'q':>7} {'thr':>6} {'K':>2} | {'brute':>5} {'sqli':>5} {'FP':>3} | {'prec':>5} {'recall':>6}  (recall over all episodes)")
    for q in (0.99, 0.999, 0.9999, 1.0):
        thr = np.quantile(val, q)
        for K in (1, 3, 5):
            hit = lambda vs: sum(int((v > thr).sum() >= K) for v in vs)
            bf, sq, fp = hit(groups["brute_force"]), hit(groups["sqli"]), hit(groups["normal"])
            if fp <= 13 or (m == 5 and q == 0.99 and K == 1):
                tp = bf + sq
                prec = tp / (tp + fp) if tp + fp else 0.0
                rec = tp / (episodes["brute_force"] + episodes["sqli"])
                star = "*" if fp <= 4 else " "
                print(f"{q:>7} {thr:>6.4f} {K:>2} | {bf:>5} {sq:>5} {fp:>3}{star}| {prec:>5.3f} {rec:>6.3f}")
