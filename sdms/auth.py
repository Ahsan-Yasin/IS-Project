"""Authentication, session lifecycle and the administrative audit surface."""

import re
import secrets
import time
from functools import wraps

import click
from flask import Blueprint, current_app, flash, g, make_response, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .security import mac, session_fingerprint
from .store import append_event, transaction, verify_audit

bp = Blueprint("auth", __name__)
AUTH_COOKIE = "sdms_session"
SESSION_TTL = 8 * 60 * 60
THROTTLE_SECONDS = 10 * 60
THROTTLE_FAILURES = 10
PASSWORD_METHOD = "scrypt:32768:8:3"
USERNAME = re.compile(r"[a-z0-9_]{3,32}\Z", re.ASCII)


def keys():
    return current_app.extensions["sdms_keys"]


def current_user(db):
    token = request.cookies.get(AUTH_COOKIE, "")
    if not token or len(token) != 43:
        return None
    g.session_hash = session_fingerprint(token)
    return db.execute(
        """SELECT u.id, u.username, u.role FROM users AS u JOIN sessions AS s ON u.id = s.user_id
        WHERE s.token_hash = ? AND u.enabled = 1 AND s.expires_at > ?""",
        (g.session_hash, int(time.time())),
    ).fetchone()


def signed_in(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        from . import database

        db = database()
        with transaction(db):
            g.user = current_user(db)
            if g.user is None:
                return redirect(url_for("auth.login"), code=303)
            return view(db, *args, **kwargs)

    return wrapped


def administrator(view):
    @signed_in
    @wraps(view)
    def wrapped(db, *args, **kwargs):
        from . import error_page

        if g.user["role"] != "admin":
            append_event(db, keys().audit, g.user["id"], "admin_access", outcome="denied", detail="role_required")
            return error_page(403, "Administrator access required", "This page is available to administrators.")
        return view(db, *args, **kwargs)

    return wrapped


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def valid_username(username):
    return bool(USERNAME.fullmatch(username))


def valid_password(password):
    return 12 <= len(password) <= 128


def add_user(db, username, password_hash, role):
    return db.execute(
        "INSERT INTO users(username, password_hash, role) VALUES (?, ?, ?) ON CONFLICT(username) DO NOTHING",
        (username, password_hash, role),
    )


def record_failure(db, origin, now):
    db.execute(
        """INSERT INTO login_limits VALUES (?, 1, ?)
        ON CONFLICT(origin) DO UPDATE SET failures = failures + 1""",
        (origin, now + THROTTLE_SECONDS),
    )


@bp.route("/login", methods=("GET", "POST"))
def login():
    from . import database

    db = database()
    if current_user(db):
        return redirect(url_for("documents.library"), code=303)
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    now = int(time.time())
    origin = mac(keys().throttle, (request.remote_addr or "unknown").encode("utf-8"))
    with transaction(db):
        db.execute("DELETE FROM login_limits WHERE expires_at <= ?", (now,))
        limit = db.execute("SELECT failures FROM login_limits WHERE origin = ?", (origin,)).fetchone()
        if limit and limit["failures"] >= THROTTLE_FAILURES:
            append_event(db, keys().audit, None, "login", outcome="denied", detail="throttled")
            return render_template("login.html", error="Too many attempts. Try again in 10 minutes."), 429
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        stored_hash = user["password_hash"] if user else current_app.extensions["dummy_hash"]
        matches = check_password_hash(stored_hash, password) if len(password) <= 128 else False
        if not (user and matches and user["enabled"]):
            record_failure(db, origin, now)
            append_event(db, keys().audit, None, "login", outcome="denied", detail="invalid_credentials")
            return render_template("login.html", error="Sign-in failed. Check your username and password."), 401

        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (session_fingerprint(token), user["id"], now + SESSION_TTL))
        append_event(db, keys().audit, user["id"], "login")
        session.clear()
        response = make_response(redirect(url_for("documents.library"), code=303))
        response.set_cookie(
            AUTH_COOKIE, token, max_age=SESSION_TTL, httponly=True,
            secure=current_app.config["SESSION_COOKIE_SECURE"], samesite="Lax",
        )
        return response


@bp.route("/register", methods=("GET", "POST"))
def register():
    from . import database

    db = database()
    if current_user(db):
        return redirect(url_for("documents.library"), code=303)
    if request.method == "GET":
        return render_template("login.html", registration=True)
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    if not (valid_username(username) and valid_password(password)):
        return render_template("login.html", registration=True, error="Choose a valid username and password."), 400
    password_hash = generate_password_hash(password, method=PASSWORD_METHOD)
    with transaction(db):
        user = add_user(db, username, password_hash, "member")
        if user.rowcount != 1:
            return render_template("login.html", registration=True, error="That username is unavailable."), 409
        append_event(db, keys().audit, user.lastrowid, "register")
    flash("Account created. Sign in to open your library.", "success")
    return redirect(url_for("auth.login"), code=303)


@bp.post("/logout")
@signed_in
def logout(db):
    db.execute("DELETE FROM sessions WHERE token_hash = ?", (g.session_hash,))
    append_event(db, keys().audit, g.user["id"], "logout")
    session.clear()
    response = make_response(redirect(url_for("auth.login"), code=303))
    response.delete_cookie(AUTH_COOKIE, httponly=True, secure=current_app.config["SESSION_COOKIE_SECURE"], samesite="Lax")
    return response


@bp.get("/admin/audit")
@administrator
def audit(db):
    valid, count = verify_audit(db, keys().audit)
    if valid:
        append_event(db, keys().audit, g.user["id"], "audit_review")
        count += 1
    events = db.execute(
        """SELECT a.*, u.username FROM audit_events AS a LEFT JOIN users AS u ON a.actor_id = u.id
        ORDER BY a.seq DESC LIMIT 30"""
    ).fetchall()
    return render_template("audit.html", events=events, valid=valid, count=count)


@bp.get("/admin/accounts")
@administrator
def accounts(db):
    users = db.execute("SELECT id, username, role, enabled FROM users ORDER BY username").fetchall()
    return render_template("accounts.html", users=users)


@bp.post("/admin/accounts/<int:user_id>/status")
@administrator
def account_status(db, user_id):
    from . import error_page

    status = request.form.get("status")
    if status not in ("enable", "disable"):
        return error_page(400, "Invalid account action", "Choose enable or disable from the account list.")
    changed = db.execute("UPDATE users SET enabled = ? WHERE id = ? AND role = 'member'", (status == "enable", user_id))
    if changed.rowcount != 1:
        return error_page(404, "Account unavailable", "This account cannot be managed here.")
    if status == "disable":
        db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    append_event(db, keys().audit, g.user["id"], f"account_{status}", detail=f"user_id={user_id}")
    flash("Account status updated.", "success")
    return redirect(url_for("auth.accounts"), code=303)


def configure(app):
    app.extensions["dummy_hash"] = generate_password_hash(secrets.token_urlsafe(32), method=PASSWORD_METHOD)
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check_csrf():
        from . import error_page

        if request.method == "POST":
            expected = session.get("csrf", "")
            supplied = request.form.get("_csrf", "")
            if not expected or not secrets.compare_digest(expected.encode(), supplied.encode()):
                return error_page(403, "Form expired", "Reload the page and try again.")

    @app.cli.command("create-admin")
    @click.argument("username")
    @click.password_option()
    def create_admin(username, password):
        """Create an administrator using the local operator terminal."""
        from . import database

        username = username.strip().lower()
        if not (valid_username(username) and valid_password(password)):
            raise click.ClickException("Use a valid username and a 12–128 character password.")
        password_hash = generate_password_hash(password, method=PASSWORD_METHOD)
        db = database()
        with transaction(db):
            result = add_user(db, username, password_hash, "admin")
            if result.rowcount != 1:
                raise click.ClickException("Username already exists.")
            append_event(db, keys().audit, None, "admin_created", detail=f"user_id={result.lastrowid}")
        click.echo("Administrator created.")

    @app.cli.command("reset-password")
    @click.argument("username")
    @click.password_option()
    def reset_password(username, password):
        """Replace a verified user's password and revoke all their sessions."""
        from . import database

        if not valid_password(password):
            raise click.ClickException("Use a 12–128 character password.")
        password_hash = generate_password_hash(password, method=PASSWORD_METHOD)
        db = database()
        with transaction(db):
            user = db.execute("SELECT id FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
            if not user:
                raise click.ClickException("Unknown username.")
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user["id"]))
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
            append_event(db, keys().audit, None, "password_reset", detail=f"user_id={user['id']}")
        click.echo("Password reset and sessions revoked.")
