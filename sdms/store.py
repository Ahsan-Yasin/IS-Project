"""SQLite storage, authorization queries and the append-only audit chain."""

import hmac
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone

from .security import canonical, mac

GENESIS = "0" * 64
AUDIT_FIELDS = ("seq", "occurred_at", "actor_id", "action", "document_id", "outcome", "detail", "previous_mac")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('member', 'admin')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS session_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS login_limits (
    origin TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size > 0),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS document_owner ON documents(owner_id);
CREATE TABLE IF NOT EXISTS grants (
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor')),
    expires_at INTEGER,
    PRIMARY KEY (document_id, user_id)
);
CREATE INDEX IF NOT EXISTS grant_recipient ON grants(user_id);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    actor_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL,
    document_id TEXT,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL,
    previous_mac TEXT NOT NULL,
    mac TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL,
    mac TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'Audit records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'Audit records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_only_next BEFORE INSERT ON audit_events
WHEN new.seq != (SELECT COALESCE(MAX(seq), 0) + 1 FROM audit_events)
BEGIN SELECT RAISE(ABORT, 'Audit sequence must increase by one'); END;
CREATE TABLE IF NOT EXISTS vault.blobs (
    document_id TEXT PRIMARY KEY,
    nonce BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 17),
    wrap_nonce BLOB NOT NULL CHECK (length(wrap_nonce) = 12),
    wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) = 48)
);
"""

VISIBLE_DOCUMENTS = """
SELECT d.*, u.username AS owner, CASE WHEN d.owner_id = :viewer THEN 'owner' ELSE s.role END AS access
FROM documents AS d
JOIN users AS u ON u.id = d.owner_id
LEFT JOIN grants AS s ON s.document_id = d.id AND s.user_id = :viewer
    AND (s.expires_at IS NULL OR s.expires_at > :now)
WHERE (d.owner_id = :viewer OR s.user_id IS NOT NULL)
"""


def connect(state):
    db = sqlite3.connect(state / "metadata.sqlite3", isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA recursive_triggers = ON")
        db.execute("ATTACH DATABASE ? AS vault", (str(state / "vault.sqlite3"),))
    except BaseException:
        db.close()
        raise
    return db


@contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def initialize(state, keys):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(connect(state)) as db:
        for database in ("main", "vault"):
            mode = db.execute(f"PRAGMA {database}.journal_mode = DELETE").fetchone()[0]
            if mode != "delete":
                raise RuntimeError("Both databases require SQLite rollback journaling.")
        db.executescript(SCHEMA)
        with transaction(db):
            fingerprint = mac(keys.wrap, b"sdms/instance-key/v1")
            db.execute("INSERT OR IGNORE INTO settings VALUES ('key_check', ?)", (fingerprint,))
            stored = db.execute("SELECT value FROM settings WHERE key = 'key_check'").fetchone()[0]
            if not hmac.compare_digest(stored, fingerprint):
                raise RuntimeError("SDMS_MASTER_KEY does not match this vault.")
            db.execute("INSERT OR IGNORE INTO audit_head VALUES (1, 0, ?)", (GENESIS,))


def list_documents(db, actor):
    return db.execute(
        VISIBLE_DOCUMENTS + " ORDER BY d.updated_at DESC, d.name COLLATE NOCASE, d.id",
        {"viewer": actor, "now": int(time.time())},
    ).fetchall()


def find_document(db, actor, document_id):
    return db.execute(
        VISIBLE_DOCUMENTS + " AND d.id = :document_id",
        {"viewer": actor, "now": int(time.time()), "document_id": document_id},
    ).fetchone()


def write_blob(db, document_id, encrypted):
    db.execute(
        """INSERT INTO vault.blobs VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(document_id) DO UPDATE SET nonce=excluded.nonce, ciphertext=excluded.ciphertext,
        wrap_nonce=excluded.wrap_nonce, wrapped_key=excluded.wrapped_key""",
        (document_id, *encrypted),
    )


def append_event(db, key, actor_id, action, *, document_id=None, outcome="ok", detail=""):
    head = db.execute("SELECT seq, mac FROM audit_head WHERE id = 1").fetchone()
    fields = (
        head["seq"] + 1, datetime.now(timezone.utc).isoformat(timespec="seconds"), actor_id,
        action, document_id, outcome, detail, head["mac"],
    )
    signature = mac(key, b"audit/event/v1/" + canonical(fields))
    db.execute("INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (*fields, signature))
    db.execute("UPDATE audit_head SET seq = ?, mac = ? WHERE id = 1", (fields[0], signature))


def verify_events(rows, head, key):
    previous = GENESIS
    count = 0
    for row in rows:
        count += 1
        fields = [row[field] for field in AUDIT_FIELDS]
        try:
            signature = mac(key, b"audit/event/v1/" + canonical(fields))
        except (TypeError, ValueError):
            return False, count - 1
        if row["seq"] != count or row["previous_mac"] != previous:
            return False, count - 1
        if not matching_mac(row["mac"], signature):
            return False, count - 1
        previous = signature
    return head is not None and count == head["seq"] and matching_mac(head["mac"], previous), count


def matching_mac(value, expected):
    return isinstance(value, str) and hmac.compare_digest(value.encode("utf-8"), expected.encode("ascii"))


def verify_audit(db, key):
    return verify_events(
        db.execute("SELECT * FROM audit_events ORDER BY seq"),
        db.execute("SELECT seq, mac FROM audit_head WHERE id = 1").fetchone(),
        key,
    )
