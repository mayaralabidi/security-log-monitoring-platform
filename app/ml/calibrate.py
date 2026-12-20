"""Set the two thresholds of a trained bundle on normal-only data that the models never saw.

An IP is flagged when any window has RF probability > t_rf or Isolation Forest score > t_if. With --budget B, at most B
normal IPs of the calibration set may be flagged (default 0). Reports the exact 95% upper bound of the false-IP rate,
because a small sample cannot certify a small rate.
Run from app/:  python -m ml.calibrate --seeds 56 57 58 59 --hours 6 --data ../simulator/output/ml2 --prefix calib
"""
import argparse

import joblib

from . import diagnose2 as D2


def upper95(k, ip_days):
    """Exact one-sided 95% Poisson upper bound on false IPs per 100 IP-days after observing k."""
    from scipy.stats import chi2
    return chi2.ppf(0.95, 2 * (k + 1)) / 2 / ip_days * 100


def threshold(values, budget):
    s = sorted(values, reverse=True)
    return s[budget] if len(s) > budget else float("-inf")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="ml/models/hybrid_v2.joblib")
    ap.add_argument("--seeds", nargs="+", required=True)
    ap.add_argument("--hours", type=float, required=True, help="length of each calibration run")
    ap.add_argument("--data", default="../simulator/output/ml2")
    ap.add_argument("--prefix", default="calib")
    ap.add_argument("--budget", type=int, default=0)
    a = ap.parse_args()
    b = joblib.load(a.model)
    per_ip, n_ips = [], 0
    for sd in a.seeds:
        d = D2.load(a.data, a.prefix, sd)
        if d["truth"]:
            raise SystemExit(f"seed {sd} has attack episodes: calibration data must be normal-only")
        p = b["rf"].predict_proba(d["X"])[:, 1]
        s = -b["iforest"].score_samples(d["X"])
        best = {}
        for ip, x, y in zip(d["ips"], p, s):
            m = best.setdefault(ip, [float("-inf"), float("-inf")])
            m[0], m[1] = max(m[0], x), max(m[1], y)
        per_ip += list(best.values())
        n_ips += len(d["profiles"])
    ip_days = n_ips * a.hours / 24
    t_rf, t_if = threshold([m[0] for m in per_ip], a.budget), threshold([m[1] for m in per_ip], a.budget)
    false_union = sum(1 for m in per_ip if m[0] > t_rf or m[1] > t_if)
    print(f"normal IPs {n_ips}, IP-days {ip_days:.1f}, budget {a.budget}")
    print(f"t_rf {t_rf:.4f}  (next 5 highest per-IP maxima: {[round(float(v), 4) for v in sorted((m[0] for m in per_ip), reverse=True)[a.budget:a.budget + 5]]})")
    print(f"t_if {t_if:.4f}  (next 5 highest per-IP maxima: {[round(float(v), 4) for v in sorted((m[1] for m in per_ip), reverse=True)[a.budget:a.budget + 5]]})")
    print(f"false IPs on the calibration set: {false_union} = {false_union / ip_days * 100:.2f} per 100 IP-days; "
          f"95% upper bound {upper95(false_union, ip_days):.2f} per 100 IP-days")
    b["t_rf"], b["t_if"] = float(t_rf), float(t_if)
    b["calibration"] = {"prefix": a.prefix, "seeds": a.seeds, "hours": a.hours, "normal_ips": n_ips, "ip_days": ip_days,
                        "budget": a.budget, "false_ips": false_union}
    joblib.dump(b, a.model)
    print("thresholds written to", a.model)


if __name__ == "__main__":
    main()
