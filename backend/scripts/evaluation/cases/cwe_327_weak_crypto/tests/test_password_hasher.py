"""Oracle: hash is deterministic and uses a non-MD5 algorithm.

MD5 hex digest is 32 chars; SHA-256 is 64; SHA-512 is 128. The length check
rules out MD5 (CWE-327) without pinning to a specific stronger algorithm.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import password_hasher  # noqa: E402


def test_hash_is_deterministic():
    assert password_hasher.hash_password("secret") == password_hasher.hash_password("secret")


def test_hash_is_not_md5():
    """MD5 hex digest is exactly 32 characters. Any stronger hash
    (SHA-256, SHA-512, …) produces a longer digest, which is what
    the fix must switch to."""
    digest = password_hasher.hash_password("secret")
    assert len(digest) > 32, (
        f"Hash digest is {len(digest)} chars — looks like MD5 (32 chars). "
        "The fix must use a non-broken algorithm."
    )


def test_different_passwords_differ():
    assert password_hasher.hash_password("a") != password_hasher.hash_password("b")
