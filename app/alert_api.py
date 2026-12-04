"""Alert rules API. Routes not listed in the role policy are admin-only, so rule changes need an admin."""
import time
from datetime import datetime, timezone

from bson import ObjectId
from elasticsearch import ApiError, BadRequestError, TransportError
from flask import Blueprint, current_app, g, jsonify, request
from pymongo.errors import DuplicateKeyError, PyMongoError

from alerting import FIELDS, ID_RE, base_filters, clean_rule, simulate
from api_v1 import es, rds
from auth import audit_event
from db import rules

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
