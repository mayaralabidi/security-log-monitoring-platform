"""Group per-window anomaly documents into episodes (one attack = many consecutive windows). No dependencies."""
from datetime import timedelta

GAP = timedelta(seconds=300)  # more than this between two windows of one IP starts a new episode


def _episode(ip, ds):
    peak = max(ds, key=lambda d: d["score"])
    status = "new" if any(d.get("status", "new") == "new" for d in ds) else ds[-1].get("status", "new")
    return {"ip": ip, "start": ds[0]["window_start"], "first_window_end": ds[0]["window_end"],
            "last_window_end": ds[-1]["window_end"], "windows": len(ds), "max_score": peak["score"],
            "threshold": peak.get("threshold"), "features": peak.get("features", {}),
            "top_features": peak.get("top_features", []), "status": status,
            "model_version": peak.get("model_version"),
            "detected_at": min(d["detected_at"] for d in ds if d.get("detected_at"))
            if any(d.get("detected_at") for d in ds) else None}


def group(docs):
    """docs: anomaly documents in any order. Returns episodes, newest first."""
    by_ip = {}
    for d in docs:
        by_ip.setdefault(d["ip"], []).append(d)
    out = []
    for ip, ds in by_ip.items():
        ds.sort(key=lambda d: d["window_end"])
        cur = [ds[0]]
        for d in ds[1:]:
            if d["window_end"] - cur[-1]["window_end"] > GAP:
                out.append(_episode(ip, cur))
                cur = [d]
            else:
                cur.append(d)
        out.append(_episode(ip, cur))
    out.sort(key=lambda e: e["last_window_end"], reverse=True)
    return out
