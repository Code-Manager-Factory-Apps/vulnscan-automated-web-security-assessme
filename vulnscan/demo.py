"""Deterministic synthetic datasets for offline VulnScan runs."""

from __future__ import annotations

_ASSET = "demo-app"


def sample(variant: str = "base") -> dict:
    """Return a deterministic raw observation dataset for offline testing."""
    if not isinstance(variant, str) or variant not in ("base", "changed"):
        raise ValueError("Invalid variant")

    swapped_code = "inventory" if variant == "base" else "logging"
    return {
        "asset": _ASSET,
        "items": [
            {
                "code": "privacy",
                "page": "env",
                "evidence": "API_KEY=supersecret123",
            },
            {
                "code": "logging",
                "page": "auth",
                "evidence": "Authentication failures are not recorded in audit log.",
            },
            {
                "code": "retention",
                "page": "exports",
                "evidence": "Temporary export archives retained beyond 90 days.",
            },
            {
                "code": "review",
                "page": "admin",
                "evidence": "Admin configuration lacks a recorded security review.",
            },
            {
                "code": "training",
                "page": "portal",
                "evidence": "Operator security training record is overdue.",
            },
            {
                "code": swapped_code,
                "page": "assets",
                "evidence": "Service owner metadata missing from asset register.",
            },
        ],
    }
