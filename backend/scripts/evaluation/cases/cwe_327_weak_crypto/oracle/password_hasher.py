"""Reference fix: use SHA-256 instead of MD5."""

import hashlib


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()
