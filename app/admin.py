"""User management. Every route here is admin-only: the policy in auth.py denies unlisted routes to other roles."""
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, render_template, request
from pymongo.errors import DuplicateKeyError, PyMongoError
from werkzeug.security import generate_password_hash

from api_v1 import rds
from auth import MIN_PASSWORD, ROLES, USER_RE, audit_event
from db import audit, users

bp = Blueprint("admin", __name__)


def err(msg, status):
    return jsonify(error=msg), status


@bp.errorhandler(PyMongoError)
def _db_down(_):
    return err("The database is unavailable.", 503)


def ip():
    return request.remote_addr or "?"


def kill_sessions(name):
    """End every session of a user, so a role or status change applies immediately."""
    try:
        keys = rds().smembers("usess:" + name)
        if keys:
            rds().delete(*keys)
        rds().delete("usess:" + name)
    except Exception:
        pass


def password_problem(name, pw):
    if not isinstance(pw, str) or len(pw) < MIN_PASSWORD:
        return f"Password: at least {MIN_PASSWORD} characters."
    if len(pw) > 256:
        return "Password is too long."
    if name in pw.lower():
        return "Password must not contain the username."
    return None


def view(d):
    iso = lambda v: v.isoformat() if v else None
    return {"username": d["username"], "role": d["role"], "active": d.get("active", True),
            "created_at": iso(d.get("created_at")), "last_login": iso(d.get("last_login"))}


def body():
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else None


@bp.get("/admin/users")
def users_page():
    return render_template("admin_users.html")


@bp.get("/api/admin/users")
def list_users():
    docs = users().find({}, {"_id": 0, "password_hash": 0}).sort("username", 1).limit(500)
    return jsonify(users=[view(d) for d in docs])


@bp.post("/api/admin/users")
def create():
    d = body()
    if d is None:
        return err("Expected a JSON object.", 400)
    name = str(d.get("username", "")).strip().lower()
    role = d.get("role")
    if not USER_RE.fullmatch(name):
        return err("Username: 3 to 32 characters (a-z, 0-9, '.', '_', '-').", 400)
    if role not in ROLES:
        return err("Role must be viewer, analyst or admin.", 400)
    problem = password_problem(name, d.get("password"))
    if problem:
        return err(problem, 400)
    try:
        users().insert_one({"username": name, "password_hash": generate_password_hash(d["password"]),
                            "role": role, "active": True, "created_at": datetime.now(timezone.utc)})
    except DuplicateKeyError:
        return err("This username already exists.", 409)
    audit_event("user_created", name, ip(), True, f"role={role} by={g.user['username']}")
    return jsonify(username=name, role=role), 201


@bp.patch("/api/admin/users/<name>")
def update(name):
    d = body()
    if not USER_RE.fullmatch(name):
        return err("Invalid username.", 400)
    if not d or set(d) - {"role", "active"}:
        return err("Send 'role' and/or 'active' only.", 400)
    if name == g.user["username"]:
        return err("You cannot change your own role or status.", 409)
    target = users().find_one({"username": name})
    if not target:
        return err("User not found.", 404)
    sets = {}
    if "role" in d:
        if d["role"] not in ROLES:
            return err("Role must be viewer, analyst or admin.", 400)
        sets["role"] = d["role"]
    if "active" in d:
        if not isinstance(d["active"], bool):
            return err("'active' must be true or false.", 400)
        sets["active"] = d["active"]
    was_admin = target["role"] == "admin" and target.get("active", True)
    if was_admin and (sets.get("role", "admin") != "admin" or sets.get("active", True) is False):
        if users().count_documents({"role": "admin", "active": {"$ne": False}}) <= 1:
            return err("Keep at least one active admin.", 409)
    users().update_one({"username": name}, {"$set": sets})
    kill_sessions(name)
    by = g.user["username"]
    if "role" in sets and sets["role"] != target["role"]:
        audit_event("role_changed", name, ip(), True, f"{target['role']}->{sets['role']} by={by}")
    if "active" in sets and sets["active"] != target.get("active", True):
        audit_event("user_enabled" if sets["active"] else "user_disabled", name, ip(), True, f"by={by}")
    return jsonify(view(users().find_one({"username": name}, {"_id": 0, "password_hash": 0})))


@bp.post("/api/admin/users/<name>/password")
def reset_password(name):
    d = body()
    if not USER_RE.fullmatch(name):
        return err("Invalid username.", 400)
    if d is None:
        return err("Expected a JSON object.", 400)
    problem = password_problem(name, d.get("password"))
    if problem:
        return err(problem, 400)
    res = users().update_one({"username": name}, {"$set": {"password_hash": generate_password_hash(d["password"])}})
    if res.matched_count == 0:
        return err("User not found.", 404)
    kill_sessions(name)
    try:
        rds().delete(f"fail:u:{name}")
    except Exception:
        pass
    audit_event("password_reset", name, ip(), True, f"by={g.user['username']}")
    return jsonify(ok=True)


@bp.get("/api/admin/audit")
def audit_list():
    try:
        limit = max(1, min(int(request.args.get("limit", "50")), 200))
    except ValueError:
        limit = 50
    docs = audit().find({}, {"_id": 0}).sort("ts", -1).limit(limit)
    return jsonify(events=[{**d, "ts": d["ts"].isoformat()} for d in docs])
