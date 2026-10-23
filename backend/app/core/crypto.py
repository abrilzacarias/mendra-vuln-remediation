"""Symmetric encryption at rest for sensitive credentials (RF-SEC-01).

Used for `User.gitlab_access_token` and any other OAuth / API token Mendra
stores. The threat model is a DB dump: an attacker with a Postgres snapshot
should not be able to impersonate users in GitLab without also obtaining
the key material.

The key lives in `settings.token_encryption_key` (env var
`TOKEN_ENCRYPTION_KEY`), separate from the DB credentials. It is a Fernet
key (URL-safe base64, 32 random bytes) — generate one with:

    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

A missing key in development uses a derivation of `secret_key` to keep
tests and local runs working; in production the env var is required.
"""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings


_FERNET: Fernet | None = None
_KEY_SOURCE: str | None = None  # tracks which key we were initialized with


def _derive_dev_key(secret: str) -> bytes:
    """Deterministic 32-byte key from `settings.secret_key` for dev/tests only.

    This is NOT a KDF for production use — the dev secret_key is public in
    the repo. It only exists so test fixtures and local-dev workflows keep
    functioning when `TOKEN_ENCRYPTION_KEY` is not set.
    """
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _get_fernet() -> Fernet:
    """Lazy, cached. Rebuilt only if `settings.token_encryption_key` changed
    between calls (useful for tests that monkeypatch the setting)."""
    global _FERNET, _KEY_SOURCE
    key_setting = settings.token_encryption_key or ""
    if key_setting:
        source = f"env:{key_setting}"
        if _FERNET is not None and _KEY_SOURCE == source:
            return _FERNET
        _FERNET = Fernet(key_setting.encode("utf-8"))
        _KEY_SOURCE = source
        return _FERNET
    # Fallback (dev/tests only): derive from secret_key.
    source = f"dev:{settings.secret_key}"
    if _FERNET is not None and _KEY_SOURCE == source:
        return _FERNET
    _FERNET = Fernet(_derive_dev_key(settings.secret_key))
    _KEY_SOURCE = source
    return _FERNET


def encrypt(plaintext: str) -> str:
    """Return `plaintext` encrypted as a Fernet token (URL-safe ascii)."""
    if plaintext is None:
        return None  # type: ignore[return-value]
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(ciphertext: str) -> str:
    """Return the plaintext for a Fernet token. Raises InvalidToken on
    tampering or wrong key; the caller decides whether that is fatal."""
    if ciphertext is None:
        return None  # type: ignore[return-value]
    return _get_fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")


def looks_encrypted(value: str) -> bool:
    """Heuristic: Fernet tokens are URL-safe base64 that start with `gAAAAA`
    (version byte 0x80 + timestamp). Lets the migration tell plaintext rows
    from already-encrypted ones without having to try/except decrypt."""
    return bool(value) and value.startswith("gAAAAA")


__all__ = ["decrypt", "encrypt", "looks_encrypted", "InvalidToken"]
