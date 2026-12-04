"""Alert rules API. Routes not listed in the role policy are admin-only, so rule changes need an admin."""
import time
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from elasticsearch import ApiError, BadRequestError, TransportError
from flask import Blueprint, current_app, g, jsonify, render_template, request
from pymongo.errors import DuplicateKeyError, PyMongoError

from alerting import (BLOCK_MINUTES, FIELDS, ID_RE, SEVERITIES, base_filters, block_problem, clean_rule,
                      record_block, simulate)
from api_v1 import es, rds
from auth import audit_event
from db import alerts, blocked_ips, rules

bp = Blueprint("alerts", __name__)


def err(msg, status):
    return jsonify(error=msg), status


@bp.errorhandler(PyMongoError)
def _mongo(_):
    return err("The database is unavailable.", 503)


@bp.errorhandler(TransportError)
@bp.errorhandler(ApiError)
def _es(e):
    current_app.logger.error("Elasticsearch error: %s", e)
    return err("The search service is unavailable.", 503)


def view(d):
    out = {k: v for k, v in d.items() if k not in ("_id", "name_key")}
    out["id"] = str(d["_id"])
    for k in ("created_at", "updated_at"):
        if out.get(k):
            out[k] = out[k].isoformat()
    return out


def check_pattern(rule):
    """Ask Elasticsearch to parse the regex once, so a bad pattern is refused before it is saved."""
    if rule["kind"] != "regex":
        return
    try:
        es().count(index="logs-security-*", query=base_filters(rule, "now-1m", "now"))
    except BadRequestError:
        raise ValueError("The pattern is not a valid regular expression.")


@bp.get("/api/alerts/rules")
def list_rules():
    docs = rules().find({}).sort("name_key", 1).limit(200)
    return jsonify(rules=[view(d) for d in docs])


@bp.post("/api/alerts/rules")
def create_rule():
    try:
        rule = clean_rule(request.get_json(silent=True))
        check_pattern(rule)
    except ValueError as e:
        return err(str(e), 400)
    now = datetime.now(timezone.utc)
    doc = {**rule, "name_key": rule["name"].lower(), "created_at": now, "updated_at": now,
           "created_by": g.user["username"]}
    try:
        rules().insert_one(doc)
    except DuplicateKeyError:
        return err("A rule with this name already exists.", 409)
    audit_event("rule_created", g.user["username"], request.remote_addr or "?", True,
                f"{rule['name']} kind={rule['kind']}")
    return jsonify(view(doc)), 201


@bp.patch("/api/alerts/rules/<rid>")
def update_rule(rid):
    if not ID_RE.fullmatch(rid):
        return err("Invalid rule id.", 400)
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or not d:
        return err("Send the fields to change.", 400)
    cur = rules().find_one({"_id": ObjectId(rid)})
    if not cur:
        return err("Rule not found.", 404)
    merged = {k: v for k, v in cur.items() if k in FIELDS}
    merged.update(d)
    try:
        rule = clean_rule(merged)
        check_pattern(rule)
    except ValueError as e:
        return err(str(e), 400)
    try:
        rules().update_one({"_id": cur["_id"]}, {"$set": {
            **rule, "name_key": rule["name"].lower(), "updated_at": datetime.now(timezone.utc)}})
    except DuplicateKeyError:
        return err("A rule with this name already exists.", 409)
    audit_event("rule_updated", g.user["username"], request.remote_addr or "?", True,
                f"{cur['name']}: {', '.join(sorted(map(str, d)))}")
    return jsonify(view(rules().find_one({"_id": cur["_id"]})))


@bp.post("/api/alerts/rules/test")
def test_rule():
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        return err("Expected a JSON object.", 400)
    d = dict(d)
    hours = d.pop("hours", 24)
    if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 168:
        return err("'hours' must be a whole number from 1 to 168.", 400)
    try:
        rule = clean_rule(d)
        return jsonify(simulate(es(), rule, hours))
    except ValueError as e:
        return err(str(e), 400)
    except BadRequestError:
        return err("The pattern is not a valid regular expression.", 400)


@bp.get("/api/alerts/worker")
def worker_status():
    try:
        raw = rds().get("worker:heartbeat")
    except Exception:
        return err("Redis is unavailable.", 503)
    if raw is None:
        return jsonify(running=False, last_check_seconds=None)
    age = max(0, int(time.time()) - int(raw))
    return jsonify(running=age < 150, last_check_seconds=age)


STATUSES = ("open", "acknowledged", "resolved", "snoozed")
ACTIONS = ("acknowledge", "resolve", "snooze", "reopen")
SNOOZE_MIN = (60, 240, 1440)
ALLOWED_FROM = {"acknowledge": ("open",), "resolve": ("open", "acknowledged", "snoozed"),
                "snooze": ("open", "acknowledged"), "reopen": ("resolved", "snoozed")}


def effective_status(d, now):
    """A snooze that has run out counts as open again."""
    if d["status"] == "snoozed" and d.get("snoozed_until") and d["snoozed_until"] <= now:
        return "open"
    return d["status"]


def status_filter(st, now):
    if st == "open":
        return {"$or": [{"status": "open"}, {"status": "snoozed", "snoozed_until": {"$lte": now}}]}
    if st == "snoozed":
        return {"status": "snoozed", "snoozed_until": {"$gt": now}}
    return {"status": st}


def alert_view(d, now, detail=False):
    iso = lambda v: v.isoformat() if v else None
    out = {"id": str(d["_id"]), "rule_id": d.get("rule_id"), "rule_name": d["rule_name"],
           "severity": d["severity"], "key": d["key"], "group_by": d.get("group_by"), "count": d["count"],
           "window_minutes": d["window_minutes"], "block_ip": d.get("block_ip", False),
           "status": effective_status(d, now), "raised_at": iso(d["raised_at"]),
           "snoozed_until": iso(d.get("snoozed_until")), "acknowledged_by": d.get("acknowledged_by"),
           "resolved_by": d.get("resolved_by"), "comments_count": len(d.get("comments", []))}
    if detail:
        out["comments"] = [{"user": c["user"], "ts": c["ts"].isoformat(), "text": c["text"]}
                           for c in d.get("comments", [])]
    return out


def _page_arg(name, default, hi):
    try:
        v = int(request.args.get(name, default))
    except ValueError:
        raise ValueError(f"'{name}' must be an integer.")
    return max(1, min(v, hi))


@bp.get("/alerts")
def alerts_page():
    return render_template("alerts.html")


@bp.get("/alerts/rules")
def rules_page():
    return render_template("rules.html")


@bp.get("/api/alerts")
def list_alerts():
    status = request.args.get("status", "open")
    sev = request.args.get("severity", "")
    if status not in STATUSES:
        return err("'status' must be open, acknowledged, resolved or snoozed.", 400)
    if sev and sev not in SEVERITIES:
        return err("'severity' must be low, medium, high or critical.", 400)
    try:
        page, per = _page_arg("page", 1, 100000), _page_arg("per_page", 15, 100)
    except ValueError as e:
        return err(str(e), 400)
    now = datetime.now(timezone.utc)
    q = status_filter(status, now)
    if sev:
        q = {"$and": [q, {"severity": sev}]}
    total = alerts().count_documents(q)
    docs = alerts().find(q).sort("raised_at", -1).skip((page - 1) * per).limit(per)
    counts = {s: alerts().count_documents(status_filter(s, now)) for s in STATUSES}
    return jsonify(total=total, page=page, per_page=per, pages=max(1, -(-total // per)), counts=counts,
                   alerts=[alert_view(d, now) for d in docs])


@bp.get("/api/alerts/<aid>")
def alert_detail(aid):
    if not ID_RE.fullmatch(aid):
        return err("Invalid alert id.", 400)
    d = alerts().find_one({"_id": ObjectId(aid)})
    if not d:
        return err("Alert not found.", 404)
    return jsonify(alert_view(d, datetime.now(timezone.utc), detail=True))


@bp.post("/api/alerts/<aid>/action")
def alert_action(aid):
    if not ID_RE.fullmatch(aid):
        return err("Invalid alert id.", 400)
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or d.get("action") not in ACTIONS:
        return err("'action' must be acknowledge, resolve, snooze or reopen.", 400)
    action, minutes = d["action"], d.get("minutes")
    if action == "snooze" and (isinstance(minutes, bool) or minutes not in SNOOZE_MIN):
        return err("'minutes' must be 60, 240 or 1440.", 400)
    cur = alerts().find_one({"_id": ObjectId(aid)})
    if not cur:
        return err("Alert not found.", 404)
    now = datetime.now(timezone.utc)
    st = effective_status(cur, now)
    if st not in ALLOWED_FROM[action]:
        return err(f"Cannot {action} an alert that is {st}.", 409)
    who = g.user["username"]
    sets = {"acknowledge": {"status": "acknowledged", "acknowledged_by": who, "acknowledged_at": now},
            "resolve": {"status": "resolved", "resolved_by": who, "resolved_at": now},
            "snooze": {"status": "snoozed", "snoozed_by": who,
                       "snoozed_until": now + timedelta(minutes=minutes or 0)},
            "reopen": {"status": "open"}}[action]
    res = alerts().update_one({"_id": cur["_id"], "status": cur["status"]}, {"$set": sets})
    if res.matched_count == 0:
        return err("The alert was changed by someone else. Reload and try again.", 409)
    audit_event(f"alert_{action}", who, request.remote_addr or "?", True, f"{cur['rule_name']} {cur['key']}")
    return jsonify(alert_view(alerts().find_one({"_id": cur["_id"]}), now, detail=True))


@bp.post("/api/alerts/<aid>/comments")
def add_comment(aid):
    if not ID_RE.fullmatch(aid):
        return err("Invalid alert id.", 400)
    d = request.get_json(silent=True)
    text = d.get("text") if isinstance(d, dict) else None
    if not isinstance(text, str) or not 1 <= len(text.strip()) <= 500:
        return err("Comment: 1 to 500 characters.", 400)
    now = datetime.now(timezone.utc)
    res = alerts().update_one({"_id": ObjectId(aid), "comments.49": {"$exists": False}},
                              {"$push": {"comments": {"user": g.user["username"], "ts": now, "text": text.strip()}}})
    if res.matched_count == 0:
        if alerts().count_documents({"_id": ObjectId(aid)}) == 0:
            return err("Alert not found.", 404)
        return err("This alert already has 50 comments.", 409)
    audit_event("alert_comment", g.user["username"], request.remote_addr or "?", True, aid)
    return jsonify(alert_view(alerts().find_one({"_id": ObjectId(aid)}), now, detail=True)), 201


def block_view(d, now):
    iso = lambda v: v.isoformat() if v else None
    active = d.get("released_at") is None and d["expires_at"] > now
    return {"id": str(d["_id"]), "ip": d["ip"], "reason": d["reason"], "source": d["source"],
            "blocked_by": d["blocked_by"], "created_at": iso(d["created_at"]), "expires_at": iso(d["expires_at"]),
            "active": active,
            "minutes_left": max(0, int((d["expires_at"] - now).total_seconds() // 60)) if active else 0,
            "total_minutes": max(1, int((d["expires_at"] - d["created_at"]).total_seconds() // 60)),
            "released_by": d.get("released_by"), "released_at": iso(d.get("released_at"))}


@bp.get("/blocked-ips")
def blocked_page():
    return render_template("blocked_ips.html")


@bp.get("/api/blocked-ips")
def list_blocked():
    status = request.args.get("status", "active")
    if status not in ("active", "history"):
        return err("'status' must be active or history.", 400)
    try:
        page, per = _page_arg("page", 1, 100000), _page_arg("per_page", 20, 100)
    except ValueError as e:
        return err(str(e), 400)
    now = datetime.now(timezone.utc)
    act = {"released_at": None, "expires_at": {"$gt": now}}
    his = {"$or": [{"released_at": {"$ne": None}}, {"expires_at": {"$lte": now}}]}
    q = act if status == "active" else his
    total = blocked_ips().count_documents(q)
    docs = blocked_ips().find(q).sort("created_at", -1).skip((page - 1) * per).limit(per)
    return jsonify(total=total, page=page, per_page=per, pages=max(1, -(-total // per)),
                   counts={"active": blocked_ips().count_documents(act), "history": blocked_ips().count_documents(his)},
                   blocked=[block_view(d, now) for d in docs])


@bp.post("/api/blocked-ips")
def create_block():
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or set(d) - {"ip", "reason", "minutes"}:
        return err("Send 'ip', 'reason' and optionally 'minutes'.", 400)
    ip, reason, minutes = d.get("ip"), d.get("reason"), d.get("minutes", 60)
    if not isinstance(ip, str):
        return err("'ip' must be text.", 400)
    ip = ip.strip()
    problem = block_problem(ip)
    if problem:
        return err(problem, 400)
    if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 100 or not reason.strip().isprintable():
        return err("Reason: 3 to 100 printable characters.", 400)
    if isinstance(minutes, bool) or minutes not in BLOCK_MINUTES:
        return err("'minutes' must be 60, 240 or 1440.", 400)
    if ip == request.remote_addr:
        return err("You cannot block your own address.", 409)
    who = g.user["username"]
    if not record_block(blocked_ips(), ip, reason.strip(), "manual", who, minutes):
        return err("This address is already blocked.", 409)
    audit_event("ip_blocked", who, request.remote_addr or "?", True, f"{ip} for {minutes} min")
    return jsonify(ip=ip, minutes=minutes), 201


@bp.post("/api/blocked-ips/<bid>/release")
def release_block(bid):
    if not ID_RE.fullmatch(bid):
        return err("Invalid id.", 400)
    now = datetime.now(timezone.utc)
    cur = blocked_ips().find_one({"_id": ObjectId(bid)})
    if not cur:
        return err("Block not found.", 404)
    res = blocked_ips().update_one({"_id": cur["_id"], "released_at": None, "expires_at": {"$gt": now}},
                                   {"$set": {"released_at": now, "released_by": g.user["username"]}})
    if res.matched_count == 0:
        return err("This block has already ended.", 409)
    audit_event("ip_released", g.user["username"], request.remote_addr or "?", True, cur["ip"])
    return jsonify(ok=True)
