import json
import os
import re
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from db import uploads
from pymongo.errors import PyMongoError
from status import list_uploads, status_for
from validation import validate

SHARED = Path(os.getenv("SHARED_DIR", "/shared"))
STAGING = SHARED / "staging"
INGEST = SHARED / "ingest"
META = SHARED / "meta"
ALLOWED_EXT = {"csv", "json", "txt", "log"}
MAX_MB = int(os.getenv("MAX_UPLOAD_MB", "50"))
STALE_SECONDS = 24 * 3600
ID_RE = re.compile(r"^[0-9a-f]{12}$")
SOURCES = {"authentication", "web_application", "other"}
TAG_RE = re.compile(r"^[a-z0-9_-]{1,40}$")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
app.config["TEMPLATES_AUTO_RELOAD"] = True

from api_v1 import bp as api_v1, bump_cache  # noqa: E402
app.register_blueprint(api_v1)
from auth import init_auth  # noqa: E402
init_auth(app)
from docs import init_docs  # noqa: E402
init_docs(app)
from admin import bp as admin_bp  # noqa: E402
app.register_blueprint(admin_bp)
from alert_api import bp as alerts_bp  # noqa: E402
app.register_blueprint(alerts_bp)


def error(message, status, **extra):
    return jsonify(error=message, **extra), status


@app.errorhandler(RequestEntityTooLarge)
def too_large(_):
    return error(f"File too large. Maximum size is {MAX_MB} MB.", 413)


def staged_file(upload_id):
    """Return the staged file for an upload id, or None."""
    if not ID_RE.fullmatch(upload_id):
        return None
    return next(STAGING.glob(f"{upload_id}__*"), None)


def purge_stale():
    cutoff = time.time() - STALE_SECONDS
    for p in STAGING.glob("*__*"):
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
        except FileNotFoundError:
            pass


def make_preview(result):
    """Columns and first lines kept in Mongo, so Details still works after the file is processed."""
    cut = lambda v: str(v)[:300]
    return {"columns": [cut(c) for c in result.get("columns", [])[:50]],
            "rows": [[cut(v) for v in r[:50]] for r in result.get("rows", [])[:10]]}


def ingest(path, result, source="other", tag=""):
    """staging -> ingest/.tmp -> atomic rename into ingest/.

    Logstash only reads ingest/*.csv|json|txt (no recursion, no dotfiles), so a
    half-written file is never picked up.
    """
    tmp_dir = INGEST / ".tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    upload_id, _, name = path.name.partition("__")
    tmp = tmp_dir / path.name

    result = validate(path, result["ext"], out=tmp)  # writes the normalised copy
    if not result["valid"]:
        tmp.unlink(missing_ok=True)
        raise ValueError("file changed during processing")

    try:
        uploads().replace_one({"upload_id": upload_id}, {
            "upload_id": upload_id,
            "filename": name,
            "ext": result["ext"],
            "expected_events": result["total_records"],
            "size": path.stat().st_size,
            "confirmed_at": datetime.now(timezone.utc),
            "source": source,
            "tag": tag,
            "preview": make_preview(result),
        }, upsert=True)
    except PyMongoError:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, INGEST / path.name)  # atomic: same filesystem
    path.unlink()
    return upload_id, name


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/")
def index():
    return render_template("home.html")


@app.get("/upload")
def upload_page():
    return render_template("upload.html", max_mb=MAX_MB, allowed=sorted(ALLOWED_EXT))


@app.post("/api/uploads")
def create_upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        return error("No file received.", 400)

    name = secure_filename(f.filename)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_EXT:
        allowed = ", ".join("." + e for e in sorted(ALLOWED_EXT))
        return error(f"Unsupported file type '.{ext}'. Allowed: {allowed}.", 415)

    STAGING.mkdir(parents=True, exist_ok=True)
    purge_stale()
    upload_id = uuid.uuid4().hex[:12]
    dest = STAGING / f"{upload_id}__{name}"
    f.save(dest)

    size = dest.stat().st_size
    if size == 0:
        dest.unlink()
        return error("The file is empty.", 400)

    return jsonify(upload_id=upload_id, filename=name, ext=ext, size=size), 201


@app.get("/api/uploads/<upload_id>/preview")
def preview_upload(upload_id):
    path = staged_file(upload_id)
    if path is None:
        return error("Upload not found. It may have expired or already been processed.", 404)
    result = validate(path, path.suffix[1:].lower())
    return jsonify(upload_id=upload_id, filename=path.name.partition("__")[2], **result)


@app.post("/api/uploads/<upload_id>/confirm")
def confirm_upload(upload_id):
    path = staged_file(upload_id)
    if path is None:
        return error("Upload not found or already processed.", 404)
    opts = request.get_json(silent=True)
    opts = opts if isinstance(opts, dict) else {}
    source = str(opts.get("source") or "other")
    tag = str(opts.get("tag") or "").strip().lower()
    if source not in SOURCES:
        return error("Invalid log source.", 400)
    if tag and not TAG_RE.fullmatch(tag):
        return error("Tag: 1 to 40 characters, only a-z, 0-9, '-' and '_'.", 400)
    result = validate(path, path.suffix[1:].lower())  # never trust the client
    if not result["valid"]:
        return error("The file did not pass validation.", 422, errors=result["errors"])
    try:
        uid, name = ingest(path, result, source, tag)
        bump_cache()
    except PyMongoError:
        return error("The metadata database is unavailable. Nothing was ingested; try again.", 503)
    except ValueError:
        return error("The file changed while it was being processed. Upload it again.", 422)
    return jsonify(upload_id=uid, filename=name, expected_events=result["total_records"])


@app.delete("/api/uploads/<upload_id>")
def discard_upload(upload_id):
    path = staged_file(upload_id)
    if path is not None:
        path.unlink(missing_ok=True)
    return "", 204

@app.get("/status")
def status_page():
    return render_template("status.html")


@app.get("/search")
def search_page():
    return render_template("search.html")


@app.get("/results")
def results_page():
    return render_template("results.html")


@app.get("/history")
def history_page():
    return render_template("history.html")


KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601").rstrip("/")
KIBANA_INTERNAL = os.getenv("KIBANA_INTERNAL_URL", "http://kibana:5601").rstrip("/")
KIBANA_DASHBOARD_ID = os.getenv("KIBANA_DASHBOARD_ID", "ae0c621f-bcb5-4465-8b1d-7558f02470f8")


@app.get("/kibana")
def kibana_page():
    return render_template("kibana.html", kibana_url=KIBANA_URL, dash_id=KIBANA_DASHBOARD_ID)


@app.get("/api/kibana/status")
def kibana_status():
    import urllib.request
    try:
        with urllib.request.urlopen(KIBANA_INTERNAL + "/api/status", timeout=2) as r:
            return jsonify(up=r.status == 200)
    except Exception:
        return jsonify(up=False)


@app.get("/api/uploads")
def list_all():
    def num(name, default):
        try:
            return int(request.args.get(name, default))
        except ValueError:
            return default
    try:
        return jsonify(list_uploads(
            q=request.args.get("q", "").strip()[:100],
            ext=request.args.get("ext", ""),
            state=request.args.get("state", ""),
            sort=request.args.get("sort", "date"),
            order=request.args.get("order", "desc"),
            page=num("page", 1),
            per_page=num("per_page", 10)))
    except PyMongoError:
        return error("The metadata database is unavailable.", 503)


@app.get("/api/uploads/<upload_id>/status")
def one_status(upload_id):
    if not ID_RE.fullmatch(upload_id):
        return error("Invalid upload id.", 400)
    st = status_for(upload_id)
    if st is None:
        return error("No ingestion found for this upload id.", 404)
    return jsonify(st)
