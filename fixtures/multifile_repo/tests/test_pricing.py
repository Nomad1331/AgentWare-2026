"""Baseline pricing smoke tests (passes baseline; omits $50 boundary and case-insensitive promo)."""

from __future__ import annotations

import sys
from pathlib import Path

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
if str(SANDBOX_ROOT) not in sys.path:
    sys.path.insert(0, str(SANDBOX_ROOT))

from src.checkout import finalize_checkout
from src.pricing import free_shipping_eligible


def test_pricing_normal_orders() -> None:
    assert free_shipping_eligible(100.0) is True
    assert free_shipping_eligible(20.0) is False
    assert finalize_checkout(100.0) == 100.0
