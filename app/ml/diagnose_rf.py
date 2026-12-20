"""SCRUM-104 phase 1: is the limit the features or the decision rule?

A supervised Random Forest on the v1 window features (labels used offline only), leave-one-seed-out on
the development seeds. Compared with the v1 Isolation Forest on the same windows. Reads only dev seeds.
Run from app/:  python -m ml.diagnose_rf --seeds 51 52 53 54 55
"""
import argparse
import json
from collections import defaultdict

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

from . import features as F
from .model import load_events, score

KS = (1, 3, 6, 12, 24)  # an IP is flagged when at least k of its windows exceed the threshold


def load(data, prefix, sd):
    base = f"{data}/{prefix}{sd}"
    with open(base + ".truth.jsonl", encoding="utf-8") as fh:
        truth = {t["ip"]: t["attack_type"] for t in map(json.loads, filter(str.strip, fh))}
    rows = list(F.iter_windows(load_events(base + ".jsonl")))
    return {"ips": [ip for ip, _, _ in rows], "X": np.array([F.vector(f) for _, _, f in rows]), "truth": truth,
            "y": np.array([1 if ip in truth else 0 for ip, _, _ in rows])}


def kth(vals, k):
    return sorted(vals, reverse=True)[k - 1] if len(vals) >= k else float("-inf")


def ip_level(parts):
    """parts: [(ips, scores, truth)] one per seed. For each k, the threshold is set so that no normal IP is
    flagged (and again allowing one); then the recall per family on the attack IPs seen. Exact, no sweep."""
    out = {}
    for k in KS:
        normal, attack = [], defaultdict(list)
        for ips, s, truth in parts:
            d = defaultdict(list)
            for ip, v in zip(ips, s):
                d[ip].append(v)
            for ip, vals in d.items():
                (attack[truth[ip]] if ip in truth else normal).append(kth(vals, k))
            for ip in truth:  # episodes with no window at all are misses, not absent
                if ip not in d:
                    attack[truth[ip]].append(float("-inf"))
        nm = sorted(normal, reverse=True)
        res = {"normal_ips": len(nm)}
        for fp in (0, 1):
            thr = nm[fp] if len(nm) > fp else float("-inf")
            res[fp] = {"thr": thr, "fam": {f: (sum(v > thr for v in vs), len(vs)) for f, vs in sorted(attack.items())}}
        out[k] = res
    return out


def show(name, table):
    print(f"\n{name}: IP-level recall, threshold set so that at most F normal IPs are flagged")
    for k, res in table.items():
        for fp in (0, 1):
            cells = "  ".join(f"{f} {a}/{b}" for f, (a, b) in res[fp]["fam"].items())
            print(f"  k={k:<2d} F={fp}  thr {res[fp]['thr']:.4f}  {cells}")
    print(f"  normal IPs: {next(iter(table.values()))['normal_ips']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", nargs="+", required=True)
    ap.add_argument("--data", default="../simulator/output/ml")
    ap.add_argument("--prefix", default="dev", help="dataset name prefix, e.g. v2dev")
    ap.add_argument("--model", default="ml/models/iforest.joblib")
    a = ap.parse_args()
    D = {sd: load(a.data, a.prefix, sd) for sd in a.seeds}
    bundle = joblib.load(a.model)
    rf_parts, if_parts = [], []
    fam, prf, pif = [], [], []
    for held in a.seeds:
        tr = [D[s] for s in a.seeds if s != held]
        rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, class_weight="balanced",
                                    random_state=0, n_jobs=-1)
        rf.fit(np.vstack([d["X"] for d in tr]), np.concatenate([d["y"] for d in tr]))
        d = D[held]
        p, q = rf.predict_proba(d["X"])[:, 1], score(bundle["model"], d["X"])
        rf_parts.append((d["ips"], p, d["truth"]))
        if_parts.append((d["ips"], q, d["truth"]))
        fam += [d["truth"].get(ip, "normal") for ip in d["ips"]]
        prf += list(p)
        pif += list(q)
    fam, prf, pif = np.array(fam), np.array(prf), np.array(pif)
    names = sorted(set(fam.tolist()))
    print("windows:", {f: int((fam == f).sum()) for f in names})
    print("\nwindow-level AUC, family vs normal (held-out seeds)")
    for f in [n for n in names if n != "normal"]:
        m = (fam == f) | (fam == "normal")
        y = (fam[m] == f).astype(int)
        print(f"  {f:18s} RF {roc_auc_score(y, prf[m]):.3f}   IsolationForest v1 {roc_auc_score(y, pif[m]):.3f}")
    show("Random Forest (supervised)", ip_level(rf_parts))
    show("Isolation Forest v1", ip_level(if_parts))
    rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, class_weight="balanced",
                                random_state=0, n_jobs=-1)
    rf.fit(np.vstack([d["X"] for d in D.values()]), np.concatenate([d["y"] for d in D.values()]))
    print("\nRF feature importance (fit on all dev seeds)")
    for n, v in sorted(zip(F.FEATURES, rf.feature_importances_), key=lambda x: -x[1]):
        print(f"  {n:15s} {v:.3f}")


if __name__ == "__main__":
    main()
