"""SCRUM-104 phase 3 check: do the v2 features fix what the v1 features could not see?

Leave-one-seed-out on the development seeds, dataset v2. Compares a Random Forest on the six v1 columns with one on
all v2 columns, lists the normal IPs that score highest (by profile), and with --lofo tests generalisation by
leaving one attack family out of training. Labels are used offline only.
Run from app/:  python -m ml.diagnose2 --seeds 51 52 53 54 55 --data ../simulator/output/ml2 --prefix v2dev --lofo --iforest
"""
import argparse
import json
from collections import Counter, defaultdict

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

from . import diagnose_rf as R
from . import features2 as F2
from .features import FEATURES as V1

R.KS = (1, 2, 3)
NOT_ML = ("forbidden_country", "slow_brute_force")  # no window reaches MIN_EVENTS: rule problems, see the report


def load(data, prefix, sd):
    base = f"{data}/{prefix}{sd}"
    with open(base + ".truth.jsonl", encoding="utf-8") as fh:
        truth = {t["ip"]: t["attack_type"] for t in map(json.loads, filter(str.strip, fh))}
    with open(base + ".profiles.json", encoding="utf-8") as fh:
        profiles = json.load(fh)
    with open(base + ".jsonl", encoding="utf-8") as fh:
        events = [e for e in map(F2.parse, fh) if e]
    rows = list(F2.iter_windows(events))
    ips = [ip for ip, _, _ in rows]
    X = np.array([F2.vector(f) for _, _, f in rows])
    fam = np.array([truth.get(ip, "normal") for ip in ips])
    return {"ips": ips, "X": X, "fam": fam, "truth": truth, "profiles": profiles}


def fit(X, y, trees, sub, seed=0):
    keep = np.where(y == 1)[0].tolist() + np.where(y == 0)[0][::sub].tolist()  # overlapping windows: every sub-th is enough
    rf = RandomForestClassifier(n_estimators=trees, min_samples_leaf=3, class_weight="balanced", random_state=seed, n_jobs=-1)
    return rf.fit(X[keep], y[keep])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", nargs="+", required=True)
    ap.add_argument("--data", default="../simulator/output/ml2")
    ap.add_argument("--prefix", default="v2dev")
    ap.add_argument("--trees", type=int, default=100)
    ap.add_argument("--sub", type=int, default=4)
    ap.add_argument("--lofo", action="store_true")
    ap.add_argument("--iforest", action="store_true", help="also score with an Isolation Forest trained on normal windows only")
    a = ap.parse_args()
    D = {sd: load(a.data, a.prefix, sd) for sd in a.seeds}
    n1 = len(V1)
    parts = {"RF on v1 columns": [], "RF on v2 columns": []}
    fam_all, p1_all, p2_all = [], [], []
    top = []
    for held in a.seeds:
        tr = [D[s] for s in a.seeds if s != held]
        Xtr, ytr = np.vstack([d["X"] for d in tr]), (np.concatenate([d["fam"] for d in tr]) != "normal").astype(int)
        m1, m2 = fit(Xtr[:, :n1], ytr, a.trees, a.sub), fit(Xtr, ytr, a.trees, a.sub)
        d = D[held]
        p1, p2 = m1.predict_proba(d["X"][:, :n1])[:, 1], m2.predict_proba(d["X"])[:, 1]
        parts["RF on v1 columns"].append((d["ips"], p1, d["truth"]))
        parts["RF on v2 columns"].append((d["ips"], p2, d["truth"]))
        fam_all += d["fam"].tolist(); p1_all += list(p1); p2_all += list(p2)
        best = {}
        for i, (ip, v) in enumerate(zip(d["ips"], p2)):
            if ip not in d["truth"] and v > best.get(ip, (-1, 0))[0]:
                best[ip] = (v, i)
        top += [(v, d["profiles"][ip], d["X"][i]) for ip, (v, i) in best.items()]
        print(f"fold {held} done", flush=True)
    fam_all, p1_all, p2_all = np.array(fam_all), np.array(p1_all), np.array(p2_all)
    names = sorted(set(fam_all.tolist()))
    print("\nwindows:", dict(Counter(fam_all.tolist())))
    print("\nwindow-level AUC (held-out seeds)             RF v1 cols   RF v2 cols")
    for f in (n for n in names if n != "normal"):
        m = (fam_all == f) | (fam_all == "normal")
        y = (fam_all[m] == f).astype(int)
        print(f"  {f:20s}                      {roc_auc_score(y, p1_all[m]):.3f}        {roc_auc_score(y, p2_all[m]):.3f}")
    for name, pt in parts.items():
        R.show(name, R.ip_level(pt))
    top.sort(key=lambda x: -x[0])
    print("\nnormal IPs by highest window score (RF v2 columns, held-out)")
    prof_tot = Counter(pr for d in D.values() for pr in d["profiles"].values())
    for thr in (0.5, 0.8):
        c = Counter(pr for v, pr, _ in top if v > thr)
        print(f"  max score > {thr}: " + ", ".join(f"{pr} {c[pr]}/{prof_tot[pr]}" for pr in sorted(prof_tot)))
    print("  top 8:")
    for v, pr, x in top[:8]:
        print(f"    {v:.4f} {pr:10s} " + " ".join(f"{k}={x[i]:.2f}" for i, k in enumerate(F2.FEATURES) if k in ("n_events", "failed_logins", "ratio_4xx", "request_rate", "distinct_paths", "max_special", "max_path_len")))
    full = fit(np.vstack([d["X"] for d in D.values()]), (np.concatenate([d["fam"] for d in D.values()]) != "normal").astype(int), a.trees, a.sub)
    print("\nRF v2 feature importance (fit on all dev seeds)")
    for n, v in sorted(zip(F2.FEATURES, full.feature_importances_), key=lambda x: -x[1]):
        print(f"  {n:20s} {v:.3f}")
    if a.iforest:
        from sklearn.ensemble import IsolationForest
        for name, cols in (("Isolation Forest on v1 columns", slice(0, n1)), ("Isolation Forest on v2 columns", slice(0, None))):
            pt = []
            for held in a.seeds:
                tr = [D[s] for s in a.seeds if s != held]
                X, f = np.vstack([x["X"] for x in tr]), np.concatenate([x["fam"] for x in tr])
                m = IsolationForest(n_estimators=200, max_samples=512, random_state=0).fit(X[f == "normal"][:, cols])
                d = D[held]
                pt.append((d["ips"], -m.score_samples(d["X"][:, cols]), d["truth"]))
            R.show(name, R.ip_level(pt))
    if a.lofo:
        fams = [f for f in names if f not in ("normal",) + NOT_ML]
        print("\nleave-one-family-out (RF v2 columns): trained WITHOUT the family, k=1, threshold set on normal IPs")
        for f in fams:
            pt = []
            for held in a.seeds:
                d = D[held]
                tr = [D[s] for s in a.seeds if s != held]
                Xtr, ftr = np.vstack([x["X"] for x in tr]), np.concatenate([x["fam"] for x in tr])
                ok = ftr != f
                m = fit(Xtr[ok], (ftr[ok] != "normal").astype(int), a.trees, a.sub)
                keep = (d["fam"] == f) | (d["fam"] == "normal")  # other families would pollute the normal threshold
                ips = [ip for ip, k in zip(d["ips"], keep) if k]
                pt.append((ips, m.predict_proba(d["X"][keep])[:, 1], {ip: t for ip, t in d["truth"].items() if t == f}))
            res = R.ip_level(pt)[1]
            (a0, b0), (a1, _) = res[0]["fam"][f], res[1]["fam"][f]
            print(f"  without {f:20s} F=0: {a0}/{b0}   F=1: {a1}/{b0}", flush=True)


if __name__ == "__main__":
    main()
