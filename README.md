# Secure Document Management System

Document Vault is a CS3002 prototype for uploading, sharing, verifying, downloading, replacing, and deleting encrypted documents. Owners decide who can access each document. Administrators manage member accounts and review the audit trail.

![Document Vault library showing two synthetic files](docs/screenshots/01-owner-library.png)

## Run locally

Requirements are Python 3.11–3.14 and a browser. From this directory in PowerShell, run:

```powershell
python -m venv .venv
./.venv/Scripts/python.exe -m pip install -r requirements.txt
$env:SDMS_MASTER_KEY = ./.venv/Scripts/python.exe -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
./.venv/Scripts/python.exe -m flask --app sdms create-admin vault_admin
./.venv/Scripts/python.exe -m flask --app sdms run --host 127.0.0.1 --port 5000
```

Open **http://127.0.0.1:5000**. The admin command prompts for a password of at least 12 characters. Create member accounts through **Create an account**. Upload a sample from `demo/` and open the document to see its access controls.

Generate the master key once per vault and restore the same value before future runs. Keep a protected backup of the key separately from the two databases. For a new disposable demonstration, use a different `SDMS_STATE` directory and a new key.

On macOS or Linux, use `.venv/bin/python` in place of the Windows executable and `export SDMS_MASTER_KEY="$(.venv/bin/python -c 'import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())')"` in place of the PowerShell assignment.

| Setting | Purpose |
| --- | --- |
| `SDMS_MASTER_KEY` | Required padded base64url encoding of exactly 32 random bytes. |
| `SDMS_STATE` | Optional path for the two SQLite databases. Defaults to `instance/`. |
| `SDMS_HTTPS=1` | Adds Secure cookies and HSTS. Use with a correctly configured HTTPS deployment. |

The Flask launch command is for loopback demonstration. A deployed instance needs a production WSGI server, TLS, protected secret injection and restricted OS permissions for the state directory.

## Verify the controls

```powershell
./.venv/Scripts/python.exe -m unittest discover -v
```

The tests create fresh vaults and use generated credentials and fictional files. The [recorded results](docs/security-test-output.txt) cover document isolation, identifier changes, ciphertext storage, integrity failure, role enforcement, revocation, audit integrity, and four application checks.

To reproduce the browser captures, install `requirements-demo.txt` and run `python -m playwright install chromium` with the project interpreter. Run `python -m demo.capture` from the repository root. Pass `--browser-executable` to use an installed Chromium-based browser. Pass `--video path.webm` for an optional viewport recording.

## Project materials

- [Implementation walkthrough and demo script](docs/PROJECT_EXPLANATION.md)
- [Architecture diagram](docs/architecture.png)
- [Screenshots from the running prototype](docs/screenshots/)
- [Test data](demo/)

The application uses Flask, Jinja and Werkzeug for HTTP, SQLite for storage, and PyCA cryptography for AES-GCM and HKDF. The [walkthrough references](docs/PROJECT_EXPLANATION.md#references) provide documentation and security guidance. OpenAI Codex assisted with implementation, documentation and test automation.
