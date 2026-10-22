"""Billing config — vulnerable: the Stripe secret key is hardcoded (CWE-798)."""

# WARNING: this literal is a well-known Stripe test token format; Gitleaks
# flags any `sk_live_` prefix of this shape as a secret.
STRIPE_SECRET_KEY = "sk_live_51H8aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJkLmNoPqRsTuVwXyZ0ABCDE"

STRIPE_API_URL = "https://api.stripe.com/v1"


def charge_customer(customer_id: str, amount_cents: int) -> dict:
    """Pretend to call Stripe; the vulnerability is in the module scope above."""
    return {
        "customer_id": customer_id,
        "amount_cents": amount_cents,
        "api_key_prefix": STRIPE_SECRET_KEY[:7],
    }
