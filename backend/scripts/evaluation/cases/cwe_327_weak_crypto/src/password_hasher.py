"""Password hasher — vulnerable: uses MD5, a broken algorithm (CWE-327)."""

import hashlib


def hash_password(password: str) -> str:
    """Return a hex digest for the given password.

    VULNERABLE: MD5 is cryptographically broken for authentication —
    collisions can be produced in milliseconds and the output can be
    pre-computed with rainbow tables. For a real deployment, a
    password-hashing KDF (bcrypt, scrypt, argon2) should be used; at
    minimum, SHA-256 is a stdlib-only improvement.
    """
    return hashlib.md5(password.encode()).hexdigest()
