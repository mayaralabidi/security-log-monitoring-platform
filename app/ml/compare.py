"""Final one-shot comparison on seeds 41-45: Isolation Forest vs three rules, IP level.
Rules are offline re-implementations (fixed clock-aligned windows, Python re instead of Lucene regexp)."""
import json, re
from collections import Counter, defaultdict
from datetime import datetime
import joblib, numpy as np
from . import features as F
from .model import load_events, score

R3 = re.compile(r"%27|union%20select|drop%20table|sleep%28", re.I)
SEEDS = (41, 42, 43, 44, 45)
base = "../simulator/output/ml"
b = joblib.load("ml/models/iforest.joblib")


def rules(path):
    t24, t5, sql = Counter(), defaultdict(Counter), set()
    for line in open(path, encoding="utf-8"):
        if not line.strip():
            continue
        e = json.loads(line)
        ip = e["source_ip"]
        if e["action"] == "login" and e["outcome"] == "failure":
            t24[ip] += 1
            ts = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()
            t5[ip][int(ts // 300)] += 1
        if R3.search(line):
            sql.add(ip)
    return {"R1 10 fails/24h": {i for i, c in t24.items() if c >= 10},
            "R2 10 fails/5min": {i for i, c in t5.items() if max(c.values()) >= 10},
            "R3 SQL regex": sql}


tot = defaultdict(Counter)
episodes, normal_ips = Counter(), 0
for sd in SEEDS:
    p = f"{base}/final{sd}"
    truth = {t["ip"]: t["attack_type"] for t in map(json.loads, open(p + ".truth.jsonl"))}
    rows = list(F.iter_windows(load_events(p + ".jsonl")))
    s = score(b["model"], np.array([F.vector(f) for _, _, f in rows]))
    flagged = {"ML iforest": {ip for (ip, _, _), v in zip(rows, s) if v > b["threshold"]}}
    flagged.update(rules(p + ".jsonl"))
    ips = {json.loads(l)["source_ip"] for l in open(p + ".jsonl") if l.strip()}
    normal = ips - set(truth)
    normal_ips += len(normal)
    episodes.update(truth.values())
    for name, fl in flagged.items():
        for ip, typ in truth.items():
            if ip in fl:
                tot[name][typ] += 1
        tot[name]["FP"] += len(fl & normal)
print("episodes:", dict(episodes), "| normal IPs:", normal_ips, "| ML threshold", round(b["threshold"], 4), "model", b["version"])
print(f"{'method':18} {'brute':>7} {'sqli':>7} {'FP':>9} {'prec':>6} {'recall':>7}  (recall over brute_force + sqli)")
n_pos = episodes["brute_force"] + episodes["sqli"]
for name, c in tot.items():
    tp = c["brute_force"] + c["sqli"]
    prec = tp / (tp + c["FP"]) if tp + c["FP"] else 0.0
    print(f"{name:18} {c['brute_force']:>3}/{episodes['brute_force']:<3} {c['sqli']:>3}/{episodes['sqli']:<3} "
          f"{c['FP']:>4}/{normal_ips:<4} {prec:>6.3f} {tp / n_pos:>7.3f}")
print("forbidden_country flagged:", {n: c["forbidden_country"] for n, c in tot.items()}, "of", episodes["forbidden_country"])
