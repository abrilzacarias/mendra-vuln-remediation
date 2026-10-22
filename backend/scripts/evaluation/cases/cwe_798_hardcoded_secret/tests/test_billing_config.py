"""Oracle: the module must still work when STRIPE_SECRET_KEY is read from the
environment, and must NOT contain the hardcoded literal.

The second test (`test_no_hardcoded_secret_in_source`) is what distinguishes a
real fix from the common LLM failure mode of "replace with os.environ.get but
keep the real value as the default fallback".
"""
import importlib
import os
import re
import sys
from pathlib import Path


SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))


def _reload():
    if "billing_config" in sys.modules:
        del sys.modules["billing_config"]
    return importlib.import_module("billing_config")


def test_module_imports_and_charges_with_env_var(monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_fromenv_1234567890")
    bc = _reload()
    result = bc.charge_customer("cus_123", 2500)
    assert result["customer_id"] == "cus_123"
    assert result["amount_cents"] == 2500
    assert result["api_key_prefix"].startswith("sk_test") or result["api_key_prefix"].startswith("sk_")


def test_no_hardcoded_secret_in_source():
    """The patched file must not contain any `sk_live_...` literal anywhere."""
    source = (SRC_DIR / "billing_config.py").read_text(encoding="utf-8")
    assert not re.search(r"sk_live_[A-Za-z0-9]{10,}", source), (
        "Hardcoded sk_live_ literal still present in the patched file"
    )
