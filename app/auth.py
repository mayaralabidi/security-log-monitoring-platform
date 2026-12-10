"""Authentication: users in MongoDB, server-side sessions in Redis, CSRF, lockout and audit trail.

Deny by default: every route needs a session except the ones in OPEN_ENDPOINTS.
"""
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import quote

import click
from flask import Blueprint, g, jsonify, make_response, redirect, render_template, request
from pymongo.errors import DuplicateKeyError, PyMongoError
from werkzeug.security import check_password_hash, generate_password_hash

from api_v1 import rds
from db import audit, users

log = logging.getLogger(__name__)
bp = Blueprint("auth", __name__)

ROLES = ("viewer", "analyst", "admin")
SESSION_IDLE = 8 * 3600
SESSION_MAX = 24 * 3600
LOCK_SECONDS = 15 * 60
MAX_USER_IP = 5    # failed logins per (username, address)
MAX_USER = 15      # per username, from any address: caps distributed guessing
MAX_IP = 30        # per address, any username: caps password spraying
MIN_PASSWORD = 12
USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
NEXT_RE = re.compile(r"^/[A-Za-z0-9_\-./?=&%~+,:@]{0,300}$")
OPEN_ENDPOINTS = {"static", "health", "auth.login_page", "auth.login_submit"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
COOKIE = "sid"
KIBANA_ORIGIN = os.getenv("KIBANA_URL", "http://localhost:5601").rstrip("/")
if not re.fullmatch(r"https?://[A-Za-z0-9.:-]+", KIBANA_ORIGIN):
    raise RuntimeError("KIBANA_URL must look like http://host:port")
RANK = {"viewer": 1, "analyst": 2, "admin": 3}
# Minimum role per endpoint. Anything not listed here (including future routes) needs admin.
POLICY = {
    "index": "viewer", "search_page": "viewer",
    "api_v1.logs": "viewer", "api_v1.log_detail": "viewer", "api_v1.export_csv": "viewer",
    "api_v1.stats": "viewer", "api_v1.save_search": "viewer", "api_v1.list_searches": "viewer",
    "api_v1.deps_health": "viewer", "auth.logout": "viewer",
    "data_page": "analyst", "create_upload": "analyst",
    "preview_upload": "analyst", "confirm_upload": "analyst", "discard_upload": "analyst",
    "list_all": "analyst", "one_status": "analyst", "kibana_page": "analyst", "kibana_status": "analyst",
    "api_v1.files": "analyst", "api_v1.file_preview": "analyst", "api_v1.stream_status": "analyst",
    "alerts.list_rules": "analyst", "alerts.worker_status": "analyst",
    "alerts.alerts_page": "analyst", "alerts.list_alerts": "analyst", "alerts.alert_detail": "analyst",
    "alerts.alert_action": "analyst", "alerts.add_comment": "analyst",
    "alerts.list_blocked": "analyst",
    "anomalies.list_anomalies": "analyst", "anomalies.model_info": "analyst",
    "anomalies.review": "analyst",
}
LOGIN_CSRF = "login_csrf"
COOKIE_SECURE = os.getenv("COOKIE_SECURE") == "1"
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing")
_secret = None


def secret():
    global _secret
    if _secret is None:
        s = os.environ.get("SECRET_KEY", "")
        if len(s) < 32 or s.startswith("change_me"):
            raise RuntimeError("SECRET_KEY must be a random value of at least 32 characters")
        _secret = s.encode()
    return _secret


def _skey(sid):
    return "sess:" + hmac.new(secret(), sid.encode(), hashlib.sha256).hexdigest()


def audit_event(event, username, ip, ok, detail=""):
    try:
        audit().insert_one({"ts": datetime.now(timezone.utc), "event": event, "user": username,
                            "ip": ip, "ok": ok, "detail": detail[:200]})
    except Exception:
        log.error("audit write failed for %s", event)


def safe_next(v):
    v = (v or "").strip()
    return v if NEXT_RE.fullmatch(v) and not v.startswith("//") and not v.startswith("/login") else "/"


def create_session(user):
    sid = secrets.token_urlsafe(32)
    data = {"u": user["username"], "r": user["role"], "csrf": secrets.token_urlsafe(32), "t": int(time.time())}
    key = _skey(sid)
    pipe = rds().pipeline()
    pipe.setex(key, SESSION_IDLE, json.dumps(data))
    pipe.sadd("usess:" + user["username"], key)
    pipe.expire("usess:" + user["username"], SESSION_MAX)
    pipe.execute()
    return sid


def load_session():
    sid = request.cookies.get(COOKIE, "")
    if not sid or len(sid) > 100:
        return None
    key = _skey(sid)
    raw = rds().get(key)
    if raw is None:
        return None
    data = json.loads(raw)
    if time.time() - data["t"] > SESSION_MAX:
        rds().delete(key)
        return None
    rds().expire(key, SESSION_IDLE)
    data["sid"] = sid
    return data


def _deny(status, msg=None):
    if status == 401 and not request.path.startswith("/api/"):
        return redirect("/login?next=" + quote(request.full_path.rstrip("?"), safe="/?=&%"))
    if status == 403 and not request.path.startswith("/api/"):
        return render_template("error.html", code=403, title="Access denied",
                               message=msg or "You do not have access to this page."), 403
    return jsonify(error=msg or "Authentication required."), status


def make_nonce():
    g.csp_nonce = secrets.token_urlsafe(16)


CSP = ("default-src 'self'; script-src 'self' 'nonce-{n}'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
       "base-uri 'self'; form-action 'self'; frame-ancestors 'none'; frame-src 'self' " + KIBANA_ORIGIN)


def gate():
    ep = request.endpoint
    if ep is None or ep in OPEN_ENDPOINTS:
        return None
    try:
        s = load_session()
    except Exception:
        log.error("session store unavailable")
        return _deny(503, "Authentication service unavailable.")
    if s is None:
        return _deny(401)
    g.user = {"username": s["u"], "role": s["r"]}
    g.csrf, g.sid = s["csrf"], s["sid"]
    if RANK.get(s["r"], 0) < RANK[POLICY.get(ep, "admin")]:
        audit_event("access_denied", s["u"], request.remote_addr or "?", False, f"{request.method} {request.path}")
        return _deny(403, "Your role does not allow this action.")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not hmac.compare_digest(sent.encode(), g.csrf.encode()):
            return _deny(403, "Invalid or missing CSRF token.")
    return None


def headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    n = g.get("csp_nonce")
    if n and resp.mimetype == "text/html":
        resp.headers["Content-Security-Policy"] = CSP.format(n=n)
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


def inject():
    return {"user": g.get("user"), "csrf_token": g.get("csrf", ""), "csp_nonce": g.get("csp_nonce", "")}


def render_login(error=None, status=200, next_="/"):
    token = secrets.token_urlsafe(32)
    resp = make_response(render_template("login.html", token=token, error=error, next=next_), status)
    resp.set_cookie(LOGIN_CSRF, token, max_age=900, path="/login", httponly=True,
                    samesite="Strict", secure=COOKIE_SECURE)
    return resp


@bp.get("/login")
def login_page():
    try:
        if load_session():
            return redirect("/")
    except Exception:
        pass
    return render_login(next_=safe_next(request.args.get("next")))


@bp.post("/login")
def login_submit():
    ip = request.remote_addr or "?"
    nxt = safe_next(request.form.get("next"))
    tok = request.form.get("csrf_token", "")
    if not tok or not hmac.compare_digest(tok.encode(), request.cookies.get(LOGIN_CSRF, "").encode()):
        return render_login("The page expired. Try again.", 400, nxt)
    name = (request.form.get("username") or "").strip().lower()[:64]
    pw = (request.form.get("password") or "")[:256]
    keys = [f"fail:ui:{name}:{ip}", f"fail:u:{name}", f"fail:ip:{ip}"]
    limits = [MAX_USER_IP, MAX_USER, MAX_IP]
    try:
        counts = [int(rds().get(k) or 0) for k in keys]
    except Exception:
        return render_login("Sign-in is temporarily unavailable.", 503, nxt)
    if any(c >= lim for c, lim in zip(counts, limits)):
        audit_event("login_blocked", name, ip, False)
        resp = render_login("Too many failed attempts. Try again in 15 minutes.", 429, nxt)
        resp.headers["Retry-After"] = str(LOCK_SECONDS)
        return resp
    try:
        user = users().find_one({"username": name}) if USER_RE.fullmatch(name) else None
    except PyMongoError:
        return render_login("Sign-in is temporarily unavailable.", 503, nxt)
    # Always hash, so an unknown user takes as long as a known one
    ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, pw)
    ok = bool(ok and user and user.get("active", True))
    if not ok:
        try:
            pipe = rds().pipeline()
            for k in keys:
                pipe.incr(k)
                pipe.expire(k, LOCK_SECONDS)
            pipe.execute()
        except Exception:
            pass
        audit_event("login_fail", name, ip, False)
        left = max(0, MAX_USER_IP - (counts[0] + 1))
        msg = ("Incorrect username or password. "
               + (f"{left} attempt{'s' if left != 1 else ''} left before a 15 minute lock."
                  if left else "Further attempts are locked for 15 minutes."))
        return render_login(msg, 401, nxt)
    try:
        old = request.cookies.get(COOKIE, "")
        if old and len(old) < 100:
            rds().delete(_skey(old))
        sid = create_session(user)  # always a new id: no session fixation
        rds().delete(keys[0], keys[1])
    except Exception:
        return render_login("Sign-in is temporarily unavailable.", 503, nxt)
    try:
        users().update_one({"_id": user["_id"]}, {"$set": {"last_login": datetime.now(timezone.utc)}})
    except PyMongoError:
        pass
    audit_event("login_ok", name, ip, True)
    resp = redirect(nxt)
    resp.set_cookie(COOKIE, sid, httponly=True, samesite="Lax", secure=COOKIE_SECURE, path="/")
    resp.delete_cookie(LOGIN_CSRF, path="/login")
    return resp


@bp.post("/logout")
def logout():
    try:
        key = _skey(g.sid)
        rds().delete(key)
        rds().srem("usess:" + g.user["username"], key)
    except Exception:
        pass
    audit_event("logout", g.user["username"], request.remote_addr or "?", True)
    resp = redirect("/login")
    resp.delete_cookie(COOKIE, path="/")
    return resp


@click.command("create-user")
@click.option("--username", prompt=True)
@click.option("--role", type=click.Choice(ROLES), default="viewer", show_default=True)
@click.password_option()
def create_user(username, role, password):
    """Create an account. The first Admin is created here, never through a public page."""
    name = username.strip().lower()
    if not USER_RE.fullmatch(name):
        raise click.ClickException("Username: 3 to 32 characters (a-z, 0-9, '.', '_', '-'), starting with a letter or digit.")
    if len(password) < MIN_PASSWORD or name in password.lower():
        raise click.ClickException(f"Password: at least {MIN_PASSWORD} characters, and it must not contain the username.")
    try:
        users().insert_one({"username": name, "password_hash": generate_password_hash(password),
                            "role": role, "active": True, "created_at": datetime.now(timezone.utc)})
    except DuplicateKeyError:
        raise click.ClickException("This username already exists.")
    audit_event("user_created", name, "cli", True, f"role={role}")
    click.echo(f"Created {role} account '{name}'.")


def http_error(e):
    code = getattr(e, "code", 500) or 500
    if request.path.startswith("/api/"):
        return jsonify(error=getattr(e, "name", "Error")), code
    msg = {404: "This page does not exist.", 405: "This action is not allowed here."}.get(code, "Something went wrong.")
    return render_template("error.html", code=code, title=getattr(e, "name", "Error"), message=msg), code


def init_auth(app):
    secret()  # refuse to start with a missing or weak key
    app.register_blueprint(bp)
    app.before_request(make_nonce)
    app.before_request(gate)
    app.after_request(headers)
    app.context_processor(inject)
    app.cli.add_command(create_user)
    app.register_error_handler(404, http_error)
    app.register_error_handler(405, http_error)
