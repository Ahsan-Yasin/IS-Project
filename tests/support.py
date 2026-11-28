"""Fixtures for disposable test vaults."""

import base64
import secrets
from contextlib import closing

from sdms import create_app
from sdms.store import connect, transaction


def make_test_vault(state):
    return create_app({
        "TESTING": True,
        "SESSION_COOKIE_SECURE": False,
        "STATE_DIR": state,
        "MASTER_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii"),
    })


def stage_invalid_ciphertext(app, document_id):
    """Supply unauthentic data for a document in a disposable test vault."""
    if not app.testing:
        raise ValueError("This fixture requires a test vault.")
    with closing(connect(app.config["STATE_DIR"])) as db, transaction(db):
        db.execute(
            "UPDATE vault.blobs SET ciphertext = zeroblob(length(ciphertext)) WHERE document_id = ?",
            (document_id,),
        )
