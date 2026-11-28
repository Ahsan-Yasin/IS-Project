"""Cryptographic boundaries for documents and audit records."""

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(frozen=True)
class Keys:
    wrap: bytes
    audit: bytes
    csrf: bytes
    throttle: bytes


def derive_keys(encoded):
    try:
        root = base64.b64decode(encoded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise ValueError("SDMS_MASTER_KEY must be a base64url-encoded 32-byte secret.") from None
    if len(root) != 32:
        raise ValueError("SDMS_MASTER_KEY must be a base64url-encoded 32-byte secret.")

    def derive(purpose):
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=b"cs3002-sdms-v1", info=purpose
        ).derive(root)

    return Keys(derive(b"wrap"), derive(b"audit"), derive(b"csrf"), derive(b"throttle"))


def canonical(fields):
    return json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def document_context(document):
    return canonical([document[field] for field in ("id", "owner_id", "revision", "name", "size")])


def seal_document(content, document, wrap_key):
    context = document_context(document)
    key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    wrap_nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, content, b"document/v1/" + context)
    wrapped = AESGCM(wrap_key).encrypt(wrap_nonce, key, b"key/v1/" + context)
    return nonce, ciphertext, wrap_nonce, wrapped


def open_document(blob, document, wrap_key):
    context = document_context(document)
    key = AESGCM(wrap_key).decrypt(blob["wrap_nonce"], blob["wrapped_key"], b"key/v1/" + context)
    return AESGCM(key).decrypt(blob["nonce"], blob["ciphertext"], b"document/v1/" + context)


def session_fingerprint(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def mac(key, message):
    return hmac.digest(key, message, "sha256").hex()
