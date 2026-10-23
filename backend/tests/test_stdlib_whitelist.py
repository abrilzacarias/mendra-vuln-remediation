"""Unit tests for RF-GATE-02 stdlib whitelist (item 10)."""

from app.remediation.stdlib_whitelist import is_stdlib_import_line


# ── Python ──────────────────────────────────────────────────────────────────


def test_python_import_os_is_stdlib():
    assert is_stdlib_import_line("import os\n", "python") is True


def test_python_import_submodule_matches_root():
    """`urllib.parse` → root `urllib` is in the whitelist."""
    assert is_stdlib_import_line("import urllib.parse\n", "python") is True


def test_python_from_import_matches_root():
    assert is_stdlib_import_line("from urllib.parse import quote\n", "python") is True


def test_python_third_party_rejected():
    assert is_stdlib_import_line("import requests\n", "python") is False
    assert is_stdlib_import_line("from cryptography.fernet import Fernet\n", "python") is False
    assert is_stdlib_import_line("import boto3\n", "python") is False


def test_python_code_line_is_not_an_import():
    assert is_stdlib_import_line("x = 1\n", "python") is False
    assert is_stdlib_import_line("def foo():\n", "python") is False
    assert is_stdlib_import_line("# import os (commented)\n", "python") is False


def test_python_import_with_whitespace():
    assert is_stdlib_import_line("    import os\n", "python") is True
    assert is_stdlib_import_line("import os  \n", "python") is True


# ── JavaScript / TypeScript ─────────────────────────────────────────────────


def test_js_es_import_crypto_is_stdlib():
    assert is_stdlib_import_line("import crypto from 'crypto';\n", "js") is True


def test_js_named_import_crypto_is_stdlib():
    assert is_stdlib_import_line("import { randomBytes } from 'crypto';\n", "js") is True


def test_js_require_crypto_is_stdlib():
    assert is_stdlib_import_line("const crypto = require('crypto');\n", "js") is True


def test_js_relative_import_rejected():
    """Relative paths are never stdlib."""
    assert is_stdlib_import_line("import x from './util';\n", "js") is False


def test_js_third_party_rejected():
    assert is_stdlib_import_line("import express from 'express';\n", "js") is False
    assert is_stdlib_import_line("const axios = require('axios');\n", "js") is False


# ── Unknown language ────────────────────────────────────────────────────────


def test_unknown_language_rejects_everything():
    """We don't have a whitelist for Ruby/Go/PHP → strict mode, no exceptions."""
    assert is_stdlib_import_line("require 'os'\n", "ruby") is False
    assert is_stdlib_import_line('import "os"\n', "go") is False
