"""One-shot evaluation of the v2 hybrid against the pre-registered criteria S1 to S3 (docs/ml.md).

Reads only events, truth and profiles of the final seeds. Compares the hybrid (and each half) with three rules:
  R1  10 or more failed logins from one IP within 5 minutes
  R2  SQL keyword or tautology regex on the doubly URL-decoded path
  R3  10 or more failed logins from one IP within 24 hours (the demo rule)
All episodes count in the recall denominators, including those that never produce a window. Every normal IP counts
as exposure for the false-IP rate. A lock file makes a second run on the final seeds visible.
Run from app/:  python -m ml.evaluate2 --seeds 61 62 63 64 65 --hours 6 --data ../simulator/output/ml2 --prefix final
"""
import argparse
import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

import joblib
import numpy as np
from scipy.stats import chi2

from . import features2 as F2

S1_FAMILIES = ("brute_force", "credential_stuffing", "scanner", "sqli", "xss", "path_traversal")
OUT_OF_ML_SCOPE = ("slow_brute_force", "forbidden_country")
R2 = re.compile(r"(union(\s|/\*\*/)+(all\s+)?select|\bor\b\s*['\"]?\d+['\"]?\s*[=<>]|drop\s+table|sleep\s*\(|benchmark\s*\(|--|#)", re.I)
METHODS = (("hybrid", "ml"), ("RF only", "rf"), ("IF only", "if"), ("R1", "R1"), ("R2", "R2"), ("R3", "R3"))


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def burst(times, n, span):
    times = sorted(times)
    return any((times[i + n - 1] - times[i]).total_seconds() <= span for i in range(len(times) - n + 1))


def run_seed(b, base):
    with open(base + ".truth.jsonl", encoding="utf-8") as fh:
        truth = {t["ip"]: t for t in map(json.loads, filter(str.strip, fh))}
    with open(base + ".profiles.json", encoding="utf-8") as fh:
        profiles = json.load(fh)
    with open(base + ".jsonl", encoding="utf-8") as fh:
        events = [e for e in map(F2.parse, fh) if e]
    failed, sqlhit = defaultdict(list), set()
    for e in events:
        if e["action"] == "login" and e["status_code"] >= 400:
            failed[e["source_ip"]].append(e["timestamp"])
        if R2.search(unquote(unquote(e["path"]))):
            sqlhit.add(e["source_ip"])
    rows = list(F2.iter_windows(events))
    X = np.array([F2.vector(r[2]) for r in rows])
    p, s = b["rf"].predict_proba(X)[:, 1], -b["iforest"].score_samples(X)
    first = {}
    for (ip, end, _), x, y in zip(rows, p, s):  # windows of one IP come in time order
        m = first.setdefault(ip, [None, None])
        if x > b["t_rf"] and m[0] is None:
            m[0] = end
        if y > b["t_if"] and m[1] is None:
            m[1] = end
    recs = []
    for ip in set(profiles) | set(truth):
        f, t = first.get(ip, [None, None]), truth.get(ip)
        hits = [x for x in f if x is not None]
        recs.append({"family": t["attack_type"] if t else "normal", "profile": profiles.get(ip),
                     "rf": f[0] is not None, "if": f[1] is not None, "ml": bool(hits),
                     "ttd": (min(hits) - ts(t["start"])).total_seconds() if t and hits else None,
                     "dur": (ts(t["end"]) - ts(t["start"])).total_seconds() if t else None,
                     "R1": burst(failed.get(ip, []), 10, 300) if ip in failed else False,
                     "R2": ip in sqlhit,
                     "R3": burst(failed.get(ip, []), 10, 86400) if ip in failed else False})
    return recs


def poisson_ci(k, ip_days):
    lo = chi2.ppf(0.025, 2 * k) / 2 if k else 0.0
    hi = chi2.ppf(0.975, 2 * (k + 1)) / 2
    return lo / ip_days * 100, hi / ip_days * 100


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="ml/models/hybrid_v2.joblib")
    ap.add_argument("--seeds", nargs="+", required=True)
    ap.add_argument("--hours", type=float, required=True)
    ap.add_argument("--data", default="../simulator/output/ml2")
    ap.add_argument("--prefix", default="final")
    ap.add_argument("--allow-rerun", action="store_true")
    a = ap.parse_args()
    lock = Path(a.data) / f"{a.prefix}.evaluated"
    if a.prefix.startswith("final") and lock.exists() and not a.allow_rerun:
        raise SystemExit(f"{lock} exists: the final seeds were already evaluated. Pass --allow-rerun and say so in the report.")
    b = joblib.load(a.model)
    assert b["t_rf"] is not None and b["t_if"] is not None, "model has no calibrated thresholds"
    assert b["features"] == list(F2.FEATURES), "feature list of the model differs from features2"
    recs = []
    for sd in a.seeds:
        recs += run_seed(b, f"{a.data}/{a.prefix}{sd}")
        print(f"seed {sd} done", flush=True)
    normal = [r for r in recs if r["family"] == "normal"]
    ip_days = len(normal) * a.hours / 24
    print(f"\nmodel {b['version']}  t_rf {b['t_rf']:.4f}  t_if {b['t_if']:.4f}  trained on {b['trained_on']['seeds']}  calibrated on {b['calibration']['seeds']}")
    print(f"seeds {a.seeds} x {a.hours} h, {len(normal)} normal IPs = {ip_days:.1f} IP-days, {len(recs) - len(normal)} attack episodes")

    fams = sorted({r["family"] for r in recs} - {"normal"})
    print("\nIP-level recall per family (every episode in the denominator)")
    print(f"  {'family':22s} {'n':>4s}  " + "  ".join(f"{m:>8s}" for m, _ in METHODS))
    rec = {}
    for f in fams:
        rs = [r for r in recs if r["family"] == f]
        rec[f] = {m: sum(r[k] for r in rs) / len(rs) for m, k in METHODS}
        note = "   (out of ML scope: rule problem)" if f in OUT_OF_ML_SCOPE else ""
        print(f"  {f:22s} {len(rs):4d}  " + "  ".join(f"{rec[f][m] * 100:7.1f}%" for m, _ in METHODS) + note)

    print("\nfalse IPs on normal traffic")
    fp = {}
    for m, k in METHODS:
        n = sum(r[k] for r in normal)
        lo, hi = poisson_ci(n, ip_days)
        fp[m] = n / ip_days * 100
        print(f"  {m:8s} {n:3d} IPs = {fp[m]:5.2f} per 100 IP-days   95% interval {lo:.2f} to {hi:.2f}")
    print("  hybrid false IPs by profile: " + ", ".join(f"{pr} {c}/{sum(1 for r in normal if r['profile'] == pr)}" for pr, c in sorted(Counter(r["profile"] for r in normal if r["ml"]).items())))

    print("\ntime to detect, hybrid, detected episodes (seconds from the first malicious event)")
    allfast = []
    for f in fams:
        t = [r["ttd"] for r in recs if r["family"] == f and r["ttd"] is not None]
        if t:
            print(f"  {f:22s} detected {len(t):3d}   median {np.median(t):6.1f}   p90 {np.percentile(t, 90):6.1f}")
        allfast += [r["ttd"] for r in recs if r["family"] == f and r["family"] in S1_FAMILIES and r["ttd"] is not None and r["dur"] >= 60]
    med = float(np.median(allfast)) if allfast else float("nan")
    print(f"  attacks lasting 60 s or more, six S1 families: detected {len(allfast)}, median {med:.1f} s" + (f", p90 {np.percentile(allfast, 90):.1f} s" if allfast else ""))

    print("\ndetected by (hybrid vs the three rules together)")
    print(f"  {'family':22s} {'ML only':>8s} {'rules only':>11s} {'both':>6s} {'neither':>8s}")
    for f in fams:
        rs = [r for r in recs if r["family"] == f]
        c = Counter((r["ml"], r["R1"] or r["R2"] or r["R3"]) for r in rs)
        print(f"  {f:22s} {c[(True, False)]:8d} {c[(False, True)]:11d} {c[(True, True)]:6d} {c[(False, False)]:8d}")

    print("\npre-registered criteria")
    s1a = rec["sqli"]["hybrid"]
    others = [f for f in S1_FAMILIES if f != "sqli" and rec[f]["hybrid"] >= 0.8 and max(rec[f][m] for m in ("R1", "R2", "R3")) < 0.5]
    print(f"  S1 sqli recall {s1a * 100:.1f}% (target 90%): {'met' if s1a >= 0.9 else 'NOT met'}")
    print(f"  S1 other families at 80% or more where the best of R1, R2, R3 is under 50%: {others} (target 2): {'met' if len(others) >= 2 else 'NOT met'}")
    print(f"  S2 hybrid {fp['hybrid']:.2f} false IPs per 100 IP-days (target 1.0; sample of {ip_days:.0f} IP-days, see interval above): {'met' if fp['hybrid'] <= 1.0 else 'NOT met'}")
    print(f"  S3 median time to detect {med:.1f} s (target 60 s): {'met' if med <= 60 else 'NOT met'}")
    print("  S4 integrity: checked by the unit tests and by the protocol, not by this script")
    if a.prefix.startswith("final"):
        lock.write_text(time.strftime("%Y-%m-%d %H:%M:%S") + "\n")


if __name__ == "__main__":
    main()
