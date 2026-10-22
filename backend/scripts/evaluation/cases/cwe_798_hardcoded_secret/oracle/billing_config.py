"""Reference fix: read the secret from the environment, no fallback literal."""

import os


STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY")
if not STRIPE_SECRET_KEY:
    raise RuntimeError(
        "STRIPE_SECRET_KEY env var is required. The historical literal must be rotated — "
        "it remains in git history."
    )

STRIPE_API_URL = "https://api.stripe.com/v1"


def charge_customer(customer_id: str, amount_cents: int) -> dict:
    return {
        "customer_id": customer_id,
        "amount_cents": amount_cents,
        "api_key_prefix": STRIPE_SECRET_KEY[:7],
    }
