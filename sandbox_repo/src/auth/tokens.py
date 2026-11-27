"""Authentication token helpers."""

from __future__ import annotations


def format_bearer_header(token: str) -> str:
    """Return Authorization bearer header value."""
    return f"Bearer {token}"
