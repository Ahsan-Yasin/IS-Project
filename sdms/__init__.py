"""Flask application factory for the Secure Document Management System."""

import io
import os
from pathlib import Path

from flask import Flask, Request, g, render_template

from . import auth, documents, store
from .security import derive_keys

MAX_DOCUMENT = 5 * 1024 * 1024


class MemoryUploadRequest(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return io.BytesIO()


def database():
    from flask import current_app

    if "db" not in g:
        g.db = store.connect(current_app.config["STATE_DIR"])
    return g.db


def error_page(code, title, message):
    return render_template("error.html", code=code, title=title, message=message), code


def create_app(config=None):
    app = Flask(__name__)
    app.request_class = MemoryUploadRequest
    app.config.from_mapping(
        STATE_DIR=os.getenv("SDMS_STATE", app.instance_path),
        MASTER_KEY=os.getenv("SDMS_MASTER_KEY"),
        SESSION_COOKIE_NAME="sdms_csrf",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SDMS_HTTPS") == "1",
        MAX_CONTENT_LENGTH=MAX_DOCUMENT + 64 * 1024,
        MAX_FORM_MEMORY_SIZE=128 * 1024,
        MAX_FORM_PARTS=12,
        DOCUMENT_BYTES=MAX_DOCUMENT,
    )
    app.config.update(config or {})
    app.config["STATE_DIR"] = Path(app.config["STATE_DIR"]).resolve()
    keys = derive_keys(app.config.pop("MASTER_KEY"))
    app.extensions["sdms_keys"] = keys
    app.secret_key = keys.csrf
    store.initialize(app.config["STATE_DIR"], keys)

    @app.teardown_appcontext
    def close_database(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        if app.config["SESSION_COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(404)
    def not_found(_error):
        return error_page(404, "Page unavailable", "This page is unavailable for your account.")

    @app.errorhandler(413)
    def too_large(_error):
        return error_page(413, "Upload too large", "Choose a file of 5 MiB or less and try again.")

    app.register_blueprint(auth.bp)
    app.register_blueprint(documents.bp)
    auth.configure(app)
    documents.configure(app)
    return app
