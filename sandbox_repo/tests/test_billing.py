"""Baseline regression test suite for sandbox_repo billing module."""

from __future__ import annotations

import sys
from pathlib import Path
import pytest

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
if str(SANDBOX_ROOT) not in sys.path:
    sys.path.insert(0, str(SANDBOX_ROOT))

from src.billing import apply_bulk_discount, calculate_invoice_total


def test_single_item_invoice_no_discount() -> None:
    assert apply_bulk_discount(10.00, 1) == 10.0
    assert calculate_invoice_total(10.00, 1, tax_rate=0.08) == 10.8


def test_bulk_discount_boundary_ten_items() -> None:
    assert apply_bulk_discount(10.00, 10) == 90.0
    assert calculate_invoice_total(10.00, 10, tax_rate=0.08) == 97.2


def test_negative_quantity_raises_value_error() -> None:
    with pytest.raises(ValueError, match="negative"):
        apply_bulk_discount(15.00, -2)
