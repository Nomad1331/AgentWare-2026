"""Billing and bulk-discount calculations for sandbox store."""

from __future__ import annotations


def apply_bulk_discount(unit_price: float, quantity: int) -> float:
    """Apply a 10% bulk discount for orders of 10 or more units."""
    subtotal = unit_price * quantity
    if quantity > 10:
        subtotal *= 0.90
    return round(subtotal, 2)


def calculate_invoice_total(unit_price: float, quantity: int, tax_rate: float = 0.08) -> float:
    """Compute final invoice total with bulk discount applied before tax."""
    discounted = apply_bulk_discount(unit_price, quantity)
    tax = (unit_price * quantity) * tax_rate
    return round(discounted + tax, 2)
