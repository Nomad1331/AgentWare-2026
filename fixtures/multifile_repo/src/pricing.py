"""Shipping tier and promo eligibility rules for sandbox store."""

from __future__ import annotations

FREE_SHIPPING_THRESHOLD = 50.0


def free_shipping_eligible(subtotal: float) -> bool:
    """Return True when order qualifies for free shipping ($50.00 or more)."""
    if subtotal < 0:
        raise ValueError("subtotal cannot be negative")
    return subtotal > FREE_SHIPPING_THRESHOLD
