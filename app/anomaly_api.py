"""Anomalies API (output of the ML worker). Routes are listed in POLICY (analyst); unlisted routes are admin-only."""
import ipaddress
from datetime import datetime, timedelta, timezone

from flask import Blueprint, g, jsonify, request
from pymongo.errors import PyMongoError

from auth import audit_event
from db import anomalies, ml_status
from ml.episodes import group

bp = Blueprint("anomalies", __name__)
STATUSES = ("new", "reviewed", "dismissed")
SILENT_AFTER = 30  # seconds without a worker tick before the state turns to "silent"
MAX_DOCS = 5000


def err(msg, status):
    return jsonify(error=msg), status


@bp.errorhandler(PyMongoError)
def _mongo(_):
    return err("The database is unavailable.", 503)


def _int(name, default, lo, hi):
    try:
        n = int(request.args.get(name, default))
    except (TypeError, ValueError):
        raise ValueError(f"'{name}' must be an integer.")
    if not lo <= n <= hi:
        raise ValueError(f"'{name}' must be between {lo} and {hi}.")
    return n


def _dt(v):
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("'start' and 'end' must be ISO 8601 dates with a time zone.")
    if d.tzinfo is None:
        raise ValueError("'start' and 'end' must be ISO 8601 dates with a time zone.")
    return d


def view(e):
    out = dict(e)
    for k in ("start", "first_window_end", "last_window_end", "detected_at"):
        if out.get(k):
            out[k] = out[k].isoformat()
    return out


@bp.get("/api/anomalies")
def list_anomalies():
    status = request.args.get("status", "new")
    if status not in STATUSES + ("all",):
        return err("'status' must be new, reviewed, dismissed or all.", 400)
    try:
        hours, page, per = _int("hours", 24, 1, 168), _int("page", 1, 1, 100000), _int("per_page", 15, 1, 100)
    except ValueError as e:
        return err(str(e), 400)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    docs = list(anomalies().find({"window_end": {"$gte": since}}, {"_id": 0}).sort("window_end", -1).limit(MAX_DOCS + 1))
    truncated = len(docs) > MAX_DOCS
    eps = group(docs[:MAX_DOCS])
    counts = {s: sum(1 for e in eps if e["status"] == s) for s in STATUSES}
    if status != "all":
        eps = [e for e in eps if e["status"] == status]
    total = len(eps)
    eps = eps[(page - 1) * per: page * per]
    return jsonify(total=total, page=page, per_page=per, pages=max(1, -(-total // per)), counts=counts,
                   hours=hours, truncated=truncated, episodes=[view(e) for e in eps])


@bp.post("/api/anomalies/review")
def review():
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        return err("A JSON body is required.", 400)
    status = d.get("status")
    if status not in STATUSES:
        return err("'status' must be new, reviewed or dismissed.", 400)
    ip = str(d.get("ip", "")).strip()
    try:
        ipaddress.ip_address(ip)
        start, end = _dt(d.get("start")), _dt(d.get("end"))
    except ValueError as e:
        return err("'ip' must be a valid IP address." if "does not appear" in str(e) else str(e), 400)
    if end < start:
        return err("'end' must not be before 'start'.", 400)
    who = g.user["username"]
    res = anomalies().update_many({"ip": ip, "window_end": {"$gte": start, "$lte": end}},
                                  {"$set": {"status": status, "reviewed_by": who,
                                            "reviewed_at": datetime.now(timezone.utc)}})
    if res.matched_count == 0:
        return err("No anomaly found for this episode.", 404)
    audit_event("anomaly_review", who, request.remote_addr or "?", True, f"{ip} {status}")
    return jsonify(ip=ip, status=status, windows=res.matched_count)


@bp.get("/api/anomalies/model")
def model_info():
    s = ml_status().find_one({"_id": "ml-worker"}, {"_id": 0})
    if not s:
        return jsonify(state="none")
    age = (datetime.now(timezone.utc) - s["last_tick"]).total_seconds()
    s["state"] = "active" if age <= SILENT_AFTER else "silent"
    s["seconds_since_tick"] = round(age)
    for k in ("last_tick", "watermark"):
        if s.get(k):
            s[k] = s[k].isoformat()
    return jsonify(s)
