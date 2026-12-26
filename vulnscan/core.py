"""Shared, privacy-safe observation model for VulnScan."""

from __future__ import annotations

import hashlib
import math
import os
import re
import tempfile
from pathlib import Path
from typing import Any


# These definitions are bundled public metadata. Evidence is never copied from
# input into a finding; it is replaced with the fixed redaction marker.
CATALOG: dict[str, dict[str, Any]] = {
    "privacy": {
        "title": "Sensitive information exposure",
        "fix": "Remove sensitive values from publicly reachable content and rotate any exposed credentials.",
        "refs": ["CWE-200"],
        "impact": 9,
        "confidence": 0.9,
    },
    "logging": {
        "title": "Insufficient security logging",
        "fix": "Record security-relevant events with appropriate access controls and retention.",
        "refs": ["CWE-778"],
        "impact": 5,
        "confidence": 0.8,
    },
    "retention": {
        "title": "Excessive data retention",
        "fix": "Define and enforce a retention period that matches the data purpose and applicable policy.",
        "refs": ["CWE-524"],
        "impact": 6,
        "confidence": 0.8,
    },
    "review": {
        "title": "Security review gap",
        "fix": "Review the affected configuration and document an owner and remediation decision.",
        "refs": ["CWE-1189"],
        "impact": 6,
        "confidence": 0.7,
    },
    "training": {
        "title": "Security training gap",
        "fix": "Provide role-appropriate security guidance and keep completion records current.",
        "refs": ["CWE-693"],
        "impact": 4,
        "confidence": 0.7,
    },
    "inventory": {
        "title": "Asset inventory gap",
        "fix": "Maintain an owned, current inventory of in-scope assets and their responsible teams.",
        "refs": ["CWE-1059"],
        "impact": 5,
        "confidence": 0.8,
    },
}

_LABEL = re.compile(r"[a-z][a-z0-9-]{0,31}\Z", re.ASCII)
_REDACTED = "[redacted]"


def _label(value: Any) -> bool:
    return isinstance(value, str) and _LABEL.fullmatch(value) is not None


def fingerprint(item: dict) -> str:
    """Return the stable identity of an observation, independent of evidence."""
    if not isinstance(item, dict):
        raise ValueError("Invalid finding")
    asset, page, code = item.get("asset"), item.get("page"), item.get("code")
    if not _label(asset) or not _label(page) or not isinstance(code, str) or code not in CATALOG:
        raise ValueError("Invalid finding")
    identity = f"{asset}|{page}|{code}".encode("utf-8")
    return hashlib.sha256(identity).hexdigest()


def severity(score: float) -> str:
    """Map a numeric score to the contract's fixed severity bands."""
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        raise ValueError("Invalid score")
    if not math.isfinite(score):
        raise ValueError("Invalid score")
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def normalize(raw: dict) -> dict:
    """Validate raw observations and return deterministic, redacted findings."""
    if not isinstance(raw, dict) or set(raw) != {"asset", "items"}:
        raise ValueError("Invalid input")
    asset = raw["asset"]
    items = raw["items"]
    if not _label(asset):
        raise ValueError("Invalid asset")
    if not isinstance(items, list) or not 1 <= len(items) <= 1000:
        raise ValueError("Invalid item count")

    findings: list[dict] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {"code", "page", "evidence"}:
            raise ValueError("Invalid item")
        code, page, evidence = item["code"], item["page"], item["evidence"]
        if not isinstance(code, str) or code not in CATALOG:
            raise ValueError("Invalid code")
        if not _label(page):
            raise ValueError("Invalid page")
        if not isinstance(evidence, str) or len(evidence) > 4096:
            raise ValueError("Invalid evidence")

        identity = fingerprint({"asset": asset, "page": page, "code": code})
        if identity in seen:
            raise ValueError("Duplicate finding")
        seen.add(identity)
        definition = CATALOG[code]
        score = round(definition["impact"] * definition["confidence"], 1)
        findings.append({
            "id": identity,
            "code": code,
            "page": page,
            "title": definition["title"],
            "fix": definition["fix"],
            "refs": list(definition["refs"]),
            "evidence": _REDACTED,
            "impact": definition["impact"],
            "confidence": definition["confidence"],
            "score": score,
            "severity": severity(score),
        })

    findings.sort(key=lambda finding: (-finding["score"], finding["id"]))
    return {"version": 1, "asset": asset, "findings": findings}


def save(path: Path, text: str) -> None:
    """Atomically write UTF-8 text, creating the parent directory if needed."""
    if not isinstance(path, Path) or not isinstance(text, str):
        raise ValueError("Invalid output")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = stream.name
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
