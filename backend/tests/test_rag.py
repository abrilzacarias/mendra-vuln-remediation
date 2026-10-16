"""Tests for the keyed-lookup RAG."""

from app.remediation.rag import get_rag_context, known_cwes


def test_returns_context_for_known_cwe():
    ctx = get_rag_context("CWE-89")
    assert "SQL Injection" in ctx
    assert "parameterized queries" in ctx.lower()
    assert "canonical fix shape" in ctx.lower()


def test_case_insensitive_lookup():
    assert get_rag_context("cwe-89") == get_rag_context("CWE-89")


def test_returns_empty_for_unknown_cwe():
    assert get_rag_context("CWE-99999") == ""


def test_returns_empty_for_none():
    assert get_rag_context(None) == ""


def test_covers_owasp_top10_core_cwes():
    known = set(known_cwes())
    # Spot-check a few of the categories that must be present for Mendra scope
    for cwe in ("CWE-78", "CWE-79", "CWE-89", "CWE-798", "CWE-22"):
        assert cwe in known, f"{cwe} missing from the RAG knowledge base"


def test_context_block_has_required_sections():
    ctx = get_rag_context("CWE-78")
    for section in ("CWE:", "Definition:", "Secure pattern:", "Canonical fix shape:"):
        assert section in ctx
