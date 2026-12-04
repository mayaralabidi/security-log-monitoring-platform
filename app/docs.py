from pathlib import Path
from flask import redirect, render_template, send_from_directory

SPEC_DIR = Path(__file__).parent / "openapi"


def init_docs(app):
    @app.get("/api/openapi.yaml")
    def openapi_spec():
        return send_from_directory(SPEC_DIR, "openapi.yaml", mimetype="application/yaml")

    @app.get("/api/docs")
    def docs_redirect():
        return redirect("/api/docs/")

    @app.get("/api/docs/")
    def docs_page():
        return render_template("docs.html")