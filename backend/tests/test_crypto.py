"""Tests for RF-SEC-01 token encryption at rest (item 12)."""

import pytest

from app.core.crypto import InvalidToken, decrypt, encrypt, looks_encrypted


def test_roundtrip_recovers_original_plaintext():
    token = "glpat-abcdef1234567890"
    assert decrypt(encrypt(token)) == token


def test_ciphertext_is_different_from_plaintext():
    token = "glpat-secret-token"
    ct = encrypt(token)
    assert token not in ct
    assert ct != token


def test_ciphertext_has_fernet_envelope():
    """Fernet tokens start with `gAAAAA` (version byte 0x80 + 48-bit
    timestamp). looks_encrypted uses this to tell plaintext apart from
    ciphertext during the migration backfill."""
    ct = encrypt("x")
    assert ct.startswith("gAAAAA")
    assert looks_encrypted(ct) is True


def test_looks_encrypted_rejects_plaintext():
    assert looks_encrypted("glpat-plain-token") is False
    assert looks_encrypted("") is False
    assert looks_encrypted(None) is False  # type: ignore[arg-type]


def test_decrypt_rejects_tampered_ciphertext():
    """Fernet is authenticated encryption. Flipping any byte must fail
    decryption rather than silently returning wrong plaintext."""
    ct = encrypt("original")
    tampered = ct[:-5] + "AAAAA" if ct[-5:] != "AAAAA" else ct[:-5] + "BBBBB"
    with pytest.raises(InvalidToken):
        decrypt(tampered)


def test_encrypt_each_call_produces_different_output():
    """Fernet tokens embed a random IV + timestamp, so repeating encryption
    of the same plaintext yields different ciphertexts. This prevents
    rainbow-table-style attacks against the DB dump."""
    a = encrypt("same")
    b = encrypt("same")
    assert a != b
    assert decrypt(a) == decrypt(b) == "same"


# ── EncryptedString SQLAlchemy TypeDecorator ────────────────────────────────


def test_type_decorator_encrypts_on_bind_and_decrypts_on_result():
    """Simulates what SQLAlchemy does around a column INSERT + SELECT."""
    from app.models.user import EncryptedString
    col = EncryptedString(1024)
    bound = col.process_bind_param("glpat-xyz", dialect=None)
    assert bound.startswith("gAAAAA")
    assert "glpat-xyz" not in bound
    unbound = col.process_result_value(bound, dialect=None)
    assert unbound == "glpat-xyz"


def test_type_decorator_passthrough_on_legacy_plaintext():
    """Row written before the migration is still plaintext. Reading it must
    not try to decrypt (would throw InvalidToken) — return as-is until the
    next write re-encrypts."""
    from app.models.user import EncryptedString
    col = EncryptedString(1024)
    assert col.process_result_value("legacy-plaintext-token", dialect=None) == "legacy-plaintext-token"


def test_type_decorator_idempotent_on_already_encrypted_bind():
    """If an ORM flush re-binds a value we previously decrypted, we must not
    double-encrypt — Fernet decrypt would fail on the next read."""
    from app.models.user import EncryptedString
    col = EncryptedString(1024)
    first = col.process_bind_param("abc", dialect=None)
    second = col.process_bind_param(first, dialect=None)
    assert second == first  # idempotent
    assert col.process_result_value(second, dialect=None) == "abc"


def test_type_decorator_none_passthrough():
    from app.models.user import EncryptedString
    col = EncryptedString(1024)
    assert col.process_bind_param(None, dialect=None) is None
    assert col.process_result_value(None, dialect=None) is None
