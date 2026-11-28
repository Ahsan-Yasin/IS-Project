# Secure Document Management System walkthrough

Document Vault protects a document at rest, checks the current user's permission every time the application handles a document, and records security events that an administrator can review. This walkthrough explains the implementation and gives the group a reproducible live demonstration.

## Start with a sample file

Follow the [README setup](../README.md#run-locally), then register two member accounts such as `demo_owner` and `demo_viewer`. Use passwords you choose for this disposable instance. Sign in as the owner and upload [site-briefing.txt](../demo/site-briefing.txt). Open the file, click **Verify integrity**, and download it. Grant the viewer access for one day. The owner page lists active grants and exposes the Revoke action.

Use a private browser window or a second browser profile to sign in as the viewer while keeping the owner session open. The viewer can open the file, download it and verify its integrity. Revoke the grant in the owner window, then reload the previously authorized page in the viewer window. The current permission check denies the request even though the viewer stays signed in. The locally downloaded file remains under the viewer's control.

Sign in as the terminal-created administrator to inspect **Audit log** and **Accounts**. The audit view lists events and verifies their linked HMACs. The administrator can disable a member account and end its sessions. File access still depends on document ownership or an explicit grant.

## Follow a request through the code

| Component | Responsibility |
| --- | --- |
| [App factory](../sdms/__init__.py) | Loads the root secret into memory, initializes storage, bounds upload requests, registers routes, and adds response security headers. |
| [Authentication](../sdms/auth.py) | Registers local member accounts, checks scrypt passwords, issues opaque sessions, validates CSRF tokens, and handles account administration. |
| [Document operations](../sdms/documents.py) | Checks the current session and document permission, then runs the upload, grant, revoke, verification, download, replace or delete action. |
| [Cryptography](../sdms/security.py) | Derives separate purpose keys, creates a fresh document key per revision, encrypts and authenticates file content, and constructs canonical inputs. |
| [Storage](../sdms/store.py) | Defines SQLite schemas, parameterized authorization queries, cross-database transactions, append guards and the audit verifier. |
| [Templates](../sdms/templates/) | Render the library, document controls and audit view using server-escaped HTML. |
| [Tests](../tests/test_security.py) | Exercise policy boundaries and invalid storage fixtures using independent temporary vaults. |

### Upload

The browser sends a multipart form with a CSRF token. Werkzeug parses file parts into memory under app request limits. The route adopts a sanitized filename and rejects an empty or oversized file. It assigns a UUID and a revision number, generates a fresh 256-bit data key, and encrypts the file using AES-256-GCM. The associated data binds the UUID, owner, revision, filename and byte count. A different AES-GCM operation wraps the data key with the derived wrapping key and a separate random nonce.

The application writes metadata and the encrypted record into separate SQLite files using one attached-database transaction. The audit event commits with them. SQLite rollback journaling supports atomic commit across attached on-disk databases. Keep both databases on local storage and preserve the rollback journal configuration. [SQLite ATTACH documentation](https://www.sqlite.org/lang_attach.html)

### Read and check integrity

The authentication gate hashes the opaque cookie and looks up an enabled user with an unexpired server-side session. The document query joins ownership and a live account-specific grant with the requested document ID. If neither matches, the app returns HTTP 404 and records the denial. For a permitted download or verify request, the app authenticates the wrapped key and then the encrypted contents. A missing blob or invalid authentication tag causes HTTP 409 and an audit event. Successful downloads are attachment responses with `Cache-Control: no-store`. The app verifies the complete file before sending any of its bytes. [PyCA AESGCM documentation](https://cryptography.io/en/stable/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM)

### Replace and delete

An owner or editor can replace the file. A replacement increments the revision and creates a new data key. Grants continue to apply to the document UUID, and the audit trail preserves the action. A viewer can read and verify. Deletion requires owner permission and a confirmation field. It removes the blob and metadata, cascades to access grants, and adds an audit event. Old backups and SQLite free pages can still hold encrypted records. Application deletion is a logical operation.

### Accounts and sessions

Werkzeug hashes passwords with scrypt using a random salt and parameters N = 32768, r = 8, p = 3. The request's connection address is HMACed for a 10-failure, 10-minute login throttle. The server stores the SHA-256 fingerprint of each high-entropy 256-bit session token and grants an eight-hour maximum lifetime. The session cookie is HttpOnly and SameSite=Lax. A separately signed CSRF cookie carries the form token. Authentication and logout rotate or clear browser state, and logout deletes the matching server record. Disabling an account or issuing a password reset removes all its sessions. [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

### Audit trail

Each event covers a sequence number, UTC time, actor, action, document ID, outcome, a short detail, and the prior MAC. A dedicated HKDF-derived key authenticates these fields with HMAC-SHA-256. A head record tracks the last sequence number and MAC. SQLite triggers reject updates and deletions of audit rows and enforce sequential appends. The admin view recomputes the chain and compares it with the head. Repeated login failures or permission denials, unexpected share changes, and integrity failures warrant investigation in context. Admin review is manual. [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

## Data and trust boundaries

![Browser, app, key store, metadata database and encrypted blob database](architecture.png)

- The browser holds a session token, submits plaintext uploads to the trusted app, and receives plaintext only on authorized downloads. A deployed proxy must terminate TLS and enforce request and connection limits.
- The metadata database holds usernames, salted password hashes, token fingerprints, file names and sizes, ownership, grants, audit records and throttle state. A metadata read can reveal filenames, relationships and historical activity.
- The vault database holds document IDs, AES-GCM ciphertext, wrapped keys and nonces. A vault read reveals approximate sizes, file count and identifiers. Keep the root secret separate from both files.
- The process holds derived keys and temporarily handles plaintext in RAM. A process or host compromise can expose both. Self-registration identifies a local account and leaves real-world identity proof to the operator.

## Key and credential recovery

Keep the same randomly generated `SDMS_MASTER_KEY` for an existing vault. The application checks the key against a stored instance fingerprint before accepting requests. The wrapped file keys depend on the root secret. Losing all copies of the secret prevents decryption and audit verification. Back up the two databases consistently with the app stopped and keep the secret in a separate controlled vault or secret manager. Restore from a protected paired database backup and the corresponding key.

If a password is exposed, disable the account and revoke unnecessary grants. A trusted operator who has verified the user can run `python -m flask --app sdms reset-password demo_viewer` with the project interpreter. The command changes the stored password hash and clears sessions. Re-enable the member only after recovery. Still-valid grants resume when the account is re-enabled. Password recovery and file decryption use different secrets.

If a root secret is exposed, assume access to any captured ciphertext encrypted under it. Rotate via an authorized migration using a newly provisioned vault and verified data recovery, then retire old encrypted copies according to policy. A production version would use versioned keys in a KMS and an independent audit checkpoint. Logs in this prototype can detect altered content or a missing suffix relative to the saved head. An attacker controlling both databases and their historical snapshots could roll the chain and head back together.

## Demonstrate the seven security scenarios

Run `python -m unittest discover -v` with the project interpreter for the full test set. The test suite starts its own disposable vault. The [result log](security-test-output.txt) records observed responses and relevant storage assertions.

| Test | What to show |
| --- | --- |
| T1 Unauthorized access | The outsider's library omits the document. An attempt to download it returns 404 and records a denial. [Screenshot](screenshots/04-unauthorized.png) |
| T2 Identifier change | The owner account can download its own fixture. A peer-owned UUID on the same read route returns 404. [Test output](security-test-output.txt) |
| T3 Storage exposure | The test reads the disposable database files. A known plaintext marker is absent, while the metadata query exposes the name and exact size. [Test output](security-test-output.txt) |
| T4 Document modification | Verify the intact test file, then show the isolated invalid ciphertext fixture. Verification and download fail with HTTP 409. [Screenshot](screenshots/07-integrity-failure.png) |
| T5 Privilege misuse | The viewer can download the fixture. A replacement request returns 403 and the original file remains intact. [Viewer screen](screenshots/03-viewer-access.png) and [test output](security-test-output.txt) |
| T6 Revocation | Revoke a live grant. Repeat the viewer's read with the same session. The app returns 404, and the old local copy remains available. [Owner revocation](screenshots/05-owner-revocation.png) and [viewer denial](screenshots/06-revoked.png) |
| T7 Audit tampering | Test update and delete restrictions on generated rows. Compare the verified live log with edited and truncated in-memory verification inputs. [Audit screen](screenshots/08-audit-log.png) and [test output](security-test-output.txt) |

### Suggested live sequence

1. Introduce the browser, app, metadata database, ciphertext database and separate root secret using the architecture diagram.
2. Upload the sample, verify its integrity and grant viewer access. Show the viewer's permitted download.
3. Revoke the grant and refresh the viewer's page. Show the 404 and explain why the previously downloaded copy still exists.
4. Run the integrity and audit tests. Open the admin audit screen to trace the verified log and point out the denial and revocation entries.
5. Explain what a storage-only reader can learn, why the server is trusted, and why a separate audit checkpoint matters.

## Implementation limits

The prototype uses one process and SQLite write transactions, with complete files buffered in RAM up to 5 MiB. It has single-factor local accounts, a basic per-source login throttle and no background alerting. A production design should consider MFA and managed provisioning, per-account and distributed rate limits, file scanning, storage quotas, protected backups, stronger host isolation and externally retained audit checkpoints. The audit HMAC is a shared-secret integrity check. Publicly verifiable proof would require an independent verifier or a different signing design.

## References

1. Pallets. [Flask Security Considerations](https://flask.palletsprojects.com/en/stable/web-security/), [Werkzeug Utilities](https://werkzeug.palletsprojects.com/en/stable/utils/), [Jinja Template Documentation](https://jinja.palletsprojects.com/en/stable/templates/), and [Click Documentation](https://click.palletsprojects.com/).
2. PyCA. [AES-GCM API](https://cryptography.io/en/stable/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM) and [HKDF API](https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/#hkdf).
3. IETF. [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869).
4. SQLite. [ATTACH DATABASE](https://www.sqlite.org/lang_attach.html) and [CREATE TRIGGER](https://www.sqlite.org/lang_createtrigger.html).
5. OWASP. [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), [CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), and [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
6. Python Software Foundation. [hmac](https://docs.python.org/3/library/hmac.html), [secrets](https://docs.python.org/3/library/secrets.html) and [unittest](https://docs.python.org/3/library/unittest.html).
7. Microsoft. [Playwright for Python](https://playwright.dev/python/).

OpenAI Codex assisted with implementation and documentation. The example files, accounts and application captures were created for this project.
