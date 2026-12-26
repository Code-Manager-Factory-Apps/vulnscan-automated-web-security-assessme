"""Bounded offline input loading for VulnScan."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vulnscan.core import normalize

_MAX_BYTES = 2 * 1024 * 1024
_MAX_JOBS = 50


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> Any:
    raise ValueError("Invalid JSON")


def load(path: Path) -> list[dict]:
    """Load and validate a single raw job or a bounded batch of jobs."""
    if not isinstance(path, Path):
        raise ValueError("Invalid path")

    size = path.stat().st_size
    if size > _MAX_BYTES:
        raise ValueError("Input file too large")

    with path.open("rb") as stream:
        raw_bytes = stream.read(_MAX_BYTES + 1)
    if len(raw_bytes) > _MAX_BYTES:
        raise ValueError("Input file too large")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Invalid UTF-8") from None

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError:
        raise ValueError("Invalid JSON") from None

    if not isinstance(parsed, dict):
        raise ValueError("Invalid input")

    keys = set(parsed)
    if keys == {"asset", "items"}:
        jobs: list[Any] = [parsed]
    elif keys == {"jobs"}:
        raw_jobs = parsed["jobs"]
        if not isinstance(raw_jobs, list) or not 1 <= len(raw_jobs) <= _MAX_JOBS:
            raise ValueError("Invalid job count")
        jobs = list(raw_jobs)
    else:
        raise ValueError("Invalid input")

    seen_assets: set[str] = set()
    for job in jobs:
        normalized = normalize(job)
        asset = normalized["asset"]
        if asset in seen_assets:
            raise ValueError("Duplicate asset")
        seen_assets.add(asset)

    return jobs
