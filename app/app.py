import os
import uuid
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

SHARED = Path(os.getenv("SHARED_DIR", "/shared"))
STAGING = SHARED / "staging"
ALLOWED_EXT = {"csv", "json", "txt"}
MAX_MB = int(os.getenv("MAX_UPLOAD_MB", "50"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
app.config["TEMPLATES_AUTO_RELOAD"] = True


def error(message, status):
    return jsonify(error=message), status


@app.errorhandler(RequestEntityTooLarge)
def too_large(_):
    return error(f"File too large. Maximum size is {MAX_MB} MB.", 413)


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/")
def index():
    return redirect(url_for("upload_page"))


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

    upload_id = uuid.uuid4().hex[:12]
    STAGING.mkdir(parents=True, exist_ok=True)
    dest = STAGING / f"{upload_id}__{name}"
    f.save(dest)

    size = dest.stat().st_size
    if size == 0:
        dest.unlink()
        return error("The file is empty.", 400)

    return jsonify(upload_id=upload_id, filename=name, ext=ext, size=size), 201
