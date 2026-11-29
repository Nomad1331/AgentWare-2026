"""Multi-module checkout coordinator combining pricing rules."""

from __future__ import annotations

from src.pricing import free_shipping_eligible

FLAT_SHIPPING_FEE = 7.50


def finalize_checkout(subtotal: float, promo_code: str = "") -> float:
    """Compute final checkout total including promo and shipping."""
    adjusted = subtotal
    if promo_code == "SAVE10":
        adjusted = round(subtotal * 0.90, 2)
    shipping = 0.0 if free_shipping_eligible(adjusted) else FLAT_SHIPPING_FEE
    return round(adjusted + shipping, 2)
