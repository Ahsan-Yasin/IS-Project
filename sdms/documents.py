"""Document lifecycle, grants and the server-side permission gate."""

import io
import time
import uuid
from datetime import datetime, timezone
from functools import wraps

from cryptography.exceptions import InvalidTag
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from .auth import keys, signed_in
from .security import open_document, seal_document
from .store import append_event, find_document, list_documents, write_blob

bp = Blueprint("documents", __name__)
PERMISSIONS = {
    "owner": frozenset({"read", "replace", "share", "delete"}),
    "editor": frozenset({"read", "replace"}),
    "viewer": frozenset({"read"}),
}
EXPIRIES = {"never": None, "hour": 3600, "day": 86400, "week": 604800}


def event(db, action, document_id=None, outcome="ok", detail=""):
    append_event(db, keys().audit, g.user["id"], action, document_id=document_id, outcome=outcome, detail=detail)


def document_access(permission):
    def decorator(view):
        @signed_in
        @wraps(view)
        def wrapped(db, doc_id, **path_values):
            from . import error_page

            document_id = str(doc_id)
            document = find_document(db, g.user["id"], document_id)
            if document is None:
                event(db, "access", document_id, "denied", f"{permission}/unavailable")
                return error_page(404, "Document unavailable", "This document is unavailable for your account.")
            if permission not in PERMISSIONS[document["access"]]:
                event(db, "access", document_id, "denied", f"{permission}/role_required")
                return error_page(403, "Permission required", "Your document access level does not allow this action.")
            return view(db, document, **path_values)

        return wrapped

    return decorator


def read_upload():
    upload = request.files.get("document")
    if not upload or not upload.filename:
        return None, None, "Choose a file to upload."
    name = secure_filename(upload.filename) or "document.bin"
    if len(name) > 150:
        return None, None, "Use a filename of 150 characters or less."
    maximum = current_app.config["DOCUMENT_BYTES"]
    content = upload.stream.read(maximum + 1)
    if not 0 < len(content) <= maximum:
        return None, None, "Choose a non-empty file of 5 MiB or less."
    return name, content, None


def view_document(db, doc, *, error=None, integrity=None):
    grants = []
    if doc["access"] == "owner":
        grants = db.execute(
            """SELECT u.id, u.username, u.enabled, g.role, g.expires_at FROM grants AS g
            JOIN users AS u ON g.user_id = u.id WHERE g.document_id = ? ORDER BY u.username""",
            (doc["id"],),
        ).fetchall()
    return render_template("document.html", doc=doc, grants=grants, now=int(time.time()), error=error, integrity=integrity)


@bp.get("/")
@signed_in
def library(db):
    return render_template("library.html", documents=list_documents(db, g.user["id"]))


@bp.post("/documents")
@signed_in
def upload(db):
    name, content, error = read_upload()
    if error:
        return render_template("library.html", documents=list_documents(db, g.user["id"]), error=error), 400
    now = int(time.time())
    doc = {"id": str(uuid.uuid4()), "owner_id": g.user["id"], "name": name, "size": len(content), "revision": 1}
    encrypted = seal_document(content, doc, keys().wrap)
    db.execute(
        """INSERT INTO documents (id, owner_id, name, size, revision, created_at, updated_at)
        VALUES (:id, :owner_id, :name, :size, :revision, :created_at, :updated_at)""",
        {**doc, "created_at": now, "updated_at": now},
    )
    write_blob(db, doc["id"], encrypted)
    event(db, "upload", doc["id"], detail="revision=1")
    flash("Document uploaded and encrypted.", "success")
    return redirect(url_for("documents.detail", doc_id=doc["id"]), code=303)


@bp.get("/documents/<uuid:doc_id>")
@document_access("read")
def detail(db, doc):
    event(db, "open", doc["id"])
    return view_document(db, doc)


def authenticated_content(db, doc, action):
    blob = db.execute("SELECT * FROM vault.blobs WHERE document_id = ?", (doc["id"],)).fetchone()
    if blob is None:
        event(db, action, doc["id"], "failed", "missing_blob")
        return None
    try:
        content = open_document(blob, doc, keys().wrap)
    except (InvalidTag, TypeError, ValueError):
        event(db, action, doc["id"], "failed", "integrity_check_failed")
        return None
    event(db, action, doc["id"], detail=f"revision={doc['revision']}")
    return content


@bp.get("/documents/<uuid:doc_id>/download")
@document_access("read")
def download(db, doc):
    from . import error_page

    content = authenticated_content(db, doc, "download")
    if content is None:
        return error_page(409, "Document integrity check failed", "This file could not be verified. Contact its owner.")
    return send_file(io.BytesIO(content), mimetype="application/octet-stream", as_attachment=True,
                     download_name=doc["name"], conditional=False, etag=False)


@bp.post("/documents/<uuid:doc_id>/verify")
@document_access("read")
def verify(db, doc):
    content = authenticated_content(db, doc, "verify")
    if content is None:
        return view_document(db, doc, integrity="failure"), 409
    return view_document(db, doc, integrity="success")


@bp.post("/documents/<uuid:doc_id>/replace")
@document_access("replace")
def replace(db, doc):
    name, content, error = read_upload()
    if error:
        return view_document(db, doc, error=error), 400
    revised = dict(doc, name=name, size=len(content), revision=doc["revision"] + 1)
    encrypted = seal_document(content, revised, keys().wrap)
    db.execute("UPDATE documents SET name = ?, size = ?, revision = ?, updated_at = ? WHERE id = ?",
               (name, revised["size"], revised["revision"], int(time.time()), doc["id"]))
    write_blob(db, doc["id"], encrypted)
    event(db, "replace", doc["id"], detail=f"revision={revised['revision']}")
    flash("New revision uploaded and encrypted.", "success")
    return redirect(url_for("documents.detail", doc_id=doc["id"]), code=303)


@bp.post("/documents/<uuid:doc_id>/share")
@document_access("share")
def share(db, doc):
    username = request.form.get("username", "").strip().lower()
    role = request.form.get("role")
    expiry = request.form.get("expiry")
    if role not in ("editor", "viewer") or expiry not in EXPIRIES:
        return view_document(db, doc, error="Choose a valid role and expiry."), 400
    target = db.execute("SELECT id FROM users WHERE username = ? AND enabled = 1", (username,)).fetchone()
    if not target or target["id"] == doc["owner_id"]:
        return view_document(db, doc, error="Choose another active account."), 400
    seconds = EXPIRIES[expiry]
    expires_at = int(time.time()) + seconds if seconds is not None else None
    db.execute(
        """INSERT INTO grants VALUES (?, ?, ?, ?) ON CONFLICT(document_id, user_id)
        DO UPDATE SET role = excluded.role, expires_at = excluded.expires_at""",
        (doc["id"], target["id"], role, expires_at),
    )
    event(db, "grant", doc["id"], detail=f"user_id={target['id']} role={role} expiry={expiry}")
    flash(f"{role.capitalize()} access granted to {username}.", "success")
    return redirect(url_for("documents.detail", doc_id=doc["id"]), code=303)


@bp.post("/documents/<uuid:doc_id>/revoke/<int:user_id>")
@document_access("share")
def revoke(db, doc, user_id):
    removed = db.execute("DELETE FROM grants WHERE document_id = ? AND user_id = ?", (doc["id"], user_id))
    if removed.rowcount:
        event(db, "revoke", doc["id"], detail=f"user_id={user_id}")
        flash("Access revoked for future requests.", "success")
    else:
        flash("That grant is already absent.", "info")
    return redirect(url_for("documents.detail", doc_id=doc["id"]), code=303)


@bp.post("/documents/<uuid:doc_id>/delete")
@document_access("delete")
def delete(db, doc):
    from . import error_page

    if request.form.get("confirm") != "yes":
        return error_page(400, "Confirm deletion", "Confirm deletion from the document page.")
    db.execute("DELETE FROM vault.blobs WHERE document_id = ?", (doc["id"],))
    db.execute("DELETE FROM documents WHERE id = ?", (doc["id"],))
    event(db, "delete", doc["id"])
    flash("Document deleted from the vault.", "success")
    return redirect(url_for("documents.library"), code=303)


def configure(app):
    @app.template_filter("utc_date")
    def utc_date(seconds):
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%d %b %Y, %H:%M UTC")

    @app.template_filter("file_size")
    def file_size(size):
        if size < 1024:
            return f"{size:,} B"
        if size < 1024 * 1024:
            return f"{size / 1024:,.1f} KiB"
        return f"{size / (1024 * 1024):,.1f} MiB"
