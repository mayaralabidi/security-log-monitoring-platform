"""IP-level evaluation. An IP is flagged if any of its windows scores above the threshold."""
import argparse, json
from collections import defaultdict

import joblib
import numpy as np

from . import features as F
from .model import load_events, score


def run(bundle, events_path, truth_path):
    rows = list(F.iter_windows(load_events(events_path)))
    with open(truth_path, encoding="utf-8") as fh:
        truth = {t["ip"]: t["attack_type"] for t in map(json.loads, filter(str.strip, fh))}
    s = score(bundle["model"], np.array([F.vector(f) for _, _, f in rows]))
    thr = bundle["threshold"]
    best = {}
    for (ip, _, _), v in zip(rows, s):
        best[ip] = max(best.get(ip, float("-inf")), v)
    r = {"types": {}}
    for typ in sorted(set(truth.values())):
        ips = [ip for ip, t in truth.items() if t == typ]
        seen = [ip for ip in ips if ip in best]
        r["types"][typ] = {"episodes": len(ips), "seen": len(seen), "flagged": sum(best[ip] > thr for ip in seen)}
    normal = [ip for ip in best if ip not in truth]
    r["normal_ips"], r["fp"] = len(normal), sum(best[ip] > thr for ip in normal)
    nw = [v for (ip, _, _), v in zip(rows, s) if ip not in truth]
    r["normal_windows"], r["fp_windows"] = len(nw), int(sum(v > thr for v in nw))
    return r


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    return p, rc, (2 * p * rc / (p + rc) if p + rc else 0.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--seeds", nargs="+", required=True)
    a = ap.parse_args()
    bundle = joblib.load(a.model)
    tot = defaultdict(int)
    for sd in a.seeds:
        r = run(bundle, f"{a.data}/eval{sd}.jsonl", f"{a.data}/eval{sd}.truth.jsonl")
        tp = sum(v["flagged"] for v in r["types"].values())
        seen = sum(v["seen"] for v in r["types"].values())
        print(f"seed {sd}: TP {tp}/{seen} seen, FP {r['fp']}/{r['normal_ips']} normal IPs, "
              f"window FP {r['fp_windows']}/{r['normal_windows']}")
        for typ, v in r["types"].items():
            print(f"    {typ}: episodes {v['episodes']}, seen {v['seen']}, flagged {v['flagged']}")
            for k in v:
                tot[f"{typ}.{k}"] += v[k]
        tot["tp"] += tp; tot["seen"] += seen; tot["fp"] += r["fp"]; tot["normal_ips"] += r["normal_ips"]
        tot["fp_windows"] += r["fp_windows"]; tot["normal_windows"] += r["normal_windows"]
    p, rc, f1 = prf(tot["tp"], tot["fp"], tot["seen"] - tot["tp"])
    print(f"TOTAL {len(a.seeds)} seeds: TP {tot['tp']}, FN {tot['seen'] - tot['tp']}, FP {tot['fp']}, "
          f"precision {p:.3f}, recall {rc:.3f}, F1 {f1:.3f}")
    print(f"normal IPs flagged {tot['fp']}/{tot['normal_ips']}, normal windows flagged "
          f"{tot['fp_windows']}/{tot['normal_windows']}")
    for typ in ("brute_force", "sqli", "forbidden_country"):
        print(f"  {typ}: episodes {tot[typ + '.episodes']}, seen by the model {tot[typ + '.seen']}, "
              f"flagged {tot[typ + '.flagged']}")


if __name__ == "__main__":
    main()
