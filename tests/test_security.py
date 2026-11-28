"""Run with python -m unittest discover -v from the repository root."""

import io
import re
import secrets
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from sdms.auth import AUTH_COOKIE
from sdms.store import connect, transaction, verify_audit, verify_events
from tests.support import make_test_vault, stage_invalid_ciphertext

FIXTURE = Path(__file__).resolve().parents[1] / "demo" / "site-briefing.txt"
REVISED = FIXTURE.with_name("revised-briefing.txt")


class VaultTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.state = Path(work.name)
        self.app = make_test_vault(self.state)
        self.audit_key = self.app.extensions["sdms_keys"].audit
        self.owner = self.account("demo_owner")
        self.document = self.upload(self.owner)

    def csrf(self, client, page):
        form = client.get(page)
        match = re.search(rb'name="_csrf" value="([^"]+)"', form.data)
        self.assertIsNotNone(match, f"Expected form token from {page}, got {form.status_code}")
        return match.group(1).decode("ascii")

    def form(self, client, page, target, **fields):
        return client.post(target, data={"_csrf": self.csrf(client, page), **fields})

    def account(self, name, admin=False):
        client = self.app.test_client()
        password = secrets.token_urlsafe(20)
        if admin:
            result = self.app.test_cli_runner().invoke(
                args=["create-admin", name], input=f"{password}\n{password}\n"
            )
            self.assertEqual(result.exit_code, 0, result.output)
        else:
            self.assertEqual(self.form(client, "/register", "/register", username=name, password=password).status_code, 303)
        self.assertEqual(self.form(client, "/login", "/login", username=name, password=password).status_code, 303)
        return client

    def upload(self, client, payload=None, filename=None):
        response = self.form(
            client, "/", "/documents",
            document=(io.BytesIO(FIXTURE.read_bytes() if payload is None else payload), filename or FIXTURE.name),
        )
        self.assertEqual(response.status_code, 303)
        return response.headers["Location"]

    def grant(self, username, role="viewer", expiry="never"):
        result = self.form(self.owner, self.document, self.document + "/share", username=username, role=role, expiry=expiry)
        self.assertEqual(result.status_code, 303)

    def user_id(self, name):
        with closing(connect(self.state)) as db:
            return db.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0]

    def latest(self, action):
        with closing(connect(self.state)) as db:
            return db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY seq DESC LIMIT 1", (action,)).fetchone()

    def test_01_unauthorized_document_access(self):
        outsider = self.account("demo_outsider")
        self.assertNotIn(FIXTURE.name.encode(), outsider.get("/").data)
        response = outsider.get(self.document + "/download")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(FIXTURE.read_bytes(), response.data)
        self.assertEqual(self.latest("access")["outcome"], "denied")
        print("T1 outsider download: HTTP 404, no file body, denial recorded.")

    def test_02_document_identifier_boundary(self):
        peer = self.account("demo_peer")
        peer_document = self.upload(peer, filename="peer-file.txt")
        self.assertEqual(self.owner.get(self.document + "/download").status_code, 200)
        denied = self.owner.get(peer_document + "/download")
        self.assertEqual(denied.status_code, 404)
        self.assertEqual(self.latest("access")["document_id"], peer_document.rsplit("/", 1)[1])
        print("T2 authorized own UUID: HTTP 200. Other fixture UUID on the same route: HTTP 404.")

    def test_03_storage_exposure(self):
        with closing(connect(self.state)) as db:
            row = db.execute("SELECT * FROM vault.blobs").fetchone()
            metadata = db.execute("SELECT * FROM documents").fetchone()
        payload = FIXTURE.read_bytes()
        self.assertEqual(metadata["name"], FIXTURE.name)
        self.assertEqual(metadata["size"], len(payload))
        self.assertEqual(len(row["ciphertext"]), len(payload) + 16)
        self.assertEqual(len(row["wrapped_key"]), 48)
        self.assertNotIn(b"Facility briefing", (self.state / "vault.sqlite3").read_bytes())
        self.assertNotIn(b"Facility briefing", (self.state / "metadata.sqlite3").read_bytes())
        print(f"T3 plaintext {len(payload)} bytes, ciphertext {len(row['ciphertext'])} bytes, wrapped key 48 bytes.")
        print("T3 synthetic content marker absent from both database files. Name and size readable in metadata.")

    def test_04_reject_unauthentic_content(self):
        self.assertEqual(self.form(self.owner, self.document, self.document + "/verify").status_code, 200)
        stage_invalid_ciphertext(self.app, self.document.rsplit("/", 1)[1])
        verified = self.form(self.owner, self.document, self.document + "/verify")
        download = self.owner.get(self.document + "/download")
        self.assertEqual((verified.status_code, download.status_code), (409, 409))
        self.assertIn(b"Integrity check failed", verified.data)
        self.assertNotIn(FIXTURE.read_bytes(), download.data)
        self.assertEqual(self.latest("download")["detail"], "integrity_check_failed")
        print("T4 intact verify HTTP 200. Invalid fixture verify and download HTTP 409, no file body.")

    def test_05_viewer_cannot_replace(self):
        viewer = self.account("demo_viewer")
        self.grant("demo_viewer")
        self.assertEqual(viewer.get(self.document + "/download").status_code, 200)
        replacement = self.form(
            viewer, self.document, self.document + "/replace", document=(io.BytesIO(REVISED.read_bytes()), REVISED.name)
        )
        self.assertEqual(replacement.status_code, 403)
        self.assertEqual(self.owner.get(self.document + "/download").data, FIXTURE.read_bytes())
        self.assertEqual(self.latest("access")["detail"], "replace/role_required")
        print("T5 viewer download HTTP 200. Viewer replacement HTTP 403. Revision 1 content stayed intact.")

    def test_06_permission_revocation(self):
        viewer = self.account("demo_viewer")
        self.grant("demo_viewer", expiry="day")
        target = self.user_id("demo_viewer")
        prior = viewer.get(self.document + "/download")
        self.assertEqual(prior.status_code, 200)
        self.assertEqual(self.form(self.owner, self.document, f"{self.document}/revoke/{target}").status_code, 303)
        self.assertEqual(viewer.get(self.document + "/download").status_code, 404)
        self.assertNotIn(FIXTURE.name.encode(), viewer.get("/").data)
        self.assertEqual(prior.data, FIXTURE.read_bytes())
        self.assertEqual(self.latest("revoke")["outcome"], "ok")
        print("T6 same viewer session: HTTP 200 before revocation, HTTP 404 after. Prior copy still readable.")

    def test_07_audit_write_guard_and_integrity(self):
        with closing(connect(self.state)) as db, transaction(db):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                db.execute("UPDATE audit_events SET detail = 'invalid sample' WHERE seq = 1")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                db.execute("DELETE FROM audit_events WHERE seq = 1")
            valid, count = verify_audit(db, self.audit_key)
            self.assertTrue(valid)
            rows = [dict(row) for row in db.execute("SELECT * FROM audit_events ORDER BY seq")]
            head = db.execute("SELECT seq, mac FROM audit_head WHERE id = 1").fetchone()
            self.assertEqual(verify_events(rows[:-1], head, self.audit_key), (False, count - 1))
            rows[0]["detail"] = "inconsistent synthetic verification input"
            self.assertEqual(verify_events(rows, head, self.audit_key), (False, 0))
        print(f"T7 UPDATE and DELETE rejected. Live {count}-record chain valid. Edited and truncated snapshots rejected.")

    def test_08_admin_scope_and_session_disable(self):
        admin = self.account("demo_admin", admin=True)
        self.assertEqual(admin.get(self.document + "/download").status_code, 404)
        self.assertIn(b"Audit chain verified", admin.get("/admin/audit").data)
        self.assertEqual(self.owner.get("/admin/audit").status_code, 403)
        target = self.user_id("demo_owner")
        self.assertEqual(self.form(admin, "/admin/accounts", f"/admin/accounts/{target}/status", status="disable").status_code, 303)
        response = self.owner.get(self.document)
        self.assertEqual((response.status_code, response.headers["Location"]), (303, "/login"))

    def test_09_editor_lifecycle_and_owner_deletion(self):
        editor = self.account("demo_editor")
        self.grant("demo_editor", "editor")
        replacement = self.form(
            editor, self.document, self.document + "/replace", document=(io.BytesIO(REVISED.read_bytes()), REVISED.name)
        )
        self.assertEqual(replacement.status_code, 303)
        download = self.owner.get(self.document + "/download")
        self.assertEqual(download.data, REVISED.read_bytes())
        self.assertIn("attachment;", download.headers["Content-Disposition"])
        self.assertEqual(download.headers["Cache-Control"], "no-store")
        self.assertEqual(self.form(self.owner, self.document, self.document + "/delete", confirm="yes").status_code, 303)
        self.assertEqual(editor.get(self.document).status_code, 404)
        with closing(connect(self.state)) as db:
            for table in ("documents", "grants", "vault.blobs"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    def test_10_expired_grant_and_csrf(self):
        viewer = self.account("demo_viewer")
        self.grant("demo_viewer", expiry="hour")
        with closing(connect(self.state)) as db, transaction(db):
            db.execute("UPDATE grants SET expires_at = ?", (int(time.time()) - 1,))
        self.assertEqual(viewer.get(self.document).status_code, 404)
        denied = self.owner.post(self.document + "/delete", data={"confirm": "yes"})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.owner.get(self.document).status_code, 200)

    def test_11_upload_limit_and_logout(self):
        maximum = self.app.config["DOCUMENT_BYTES"]
        valid = self.upload(self.owner, b"Z" * maximum, "maximum.bin")
        self.assertEqual(len(self.owner.get(valid + "/download").data), maximum)
        response = self.form(
            self.owner, "/", "/documents", document=(io.BytesIO(b"Z" * (maximum + 1)), "too-large.bin")
        )
        self.assertEqual(response.status_code, 400)
        prior_token = self.owner.get_cookie(AUTH_COOKIE).value
        self.assertEqual(self.form(self.owner, "/", "/logout").status_code, 303)
        self.owner.set_cookie(AUTH_COOKIE, prior_token)
        self.assertEqual(self.owner.get(self.document).headers["Location"], "/login")
