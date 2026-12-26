"""Deterministic remediation grouping and report comparison."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

from .core import CATALOG, fingerprint

_LABEL = re.compile(r"[a-z][a-z0-9-]{0,31}\Z", re.ASCII)
_MAX_RULES = 100


def _read_rules(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        path = Path(__file__).with_name("groups.json")
    if not isinstance(path, Path):
        raise ValueError("Invalid rules path")
    try:
        text = path.read_text(encoding="utf-8")
        if len(text.encode("utf-8")) > 1_048_576:
            raise ValueError("Invalid rules")
        rules = json.loads(text)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError("Invalid rules") from None
    if not isinstance(rules, list) or not 1 <= len(rules) <= _MAX_RULES:
        raise ValueError("Invalid rules")

    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"id", "title", "requires", "fix"}:
            raise ValueError("Invalid rule")
        rule_id, title, requires, fix = (
            rule["id"], rule["title"], rule["requires"], rule["fix"]
        )
        if (not isinstance(rule_id, str) or _LABEL.fullmatch(rule_id) is None
                or rule_id in seen):
            raise ValueError("Invalid rule id")
        if not isinstance(title, str) or not title.strip() or len(title) > 200:
            raise ValueError("Invalid rule title")
        if not isinstance(fix, str) or not fix.strip() or len(fix) > 2000:
            raise ValueError("Invalid rule fix")
        if (not isinstance(requires, list) or not requires
                or len(requires) > len(CATALOG)
                or any(not isinstance(code, str) or code not in CATALOG for code in requires)
                or len(set(requires)) != len(requires)):
            raise ValueError("Invalid rule requirements")
        seen.add(rule_id)
    return rules


def _finding_identity_set(report: dict[str, Any]) -> set[str]:
    if not isinstance(report, dict):
        raise ValueError("Invalid report")
    if type(report.get("version")) is not int or report["version"] != 1:
        raise ValueError("Invalid report version")
    asset = report.get("asset")
    if not isinstance(asset, str) or _LABEL.fullmatch(asset) is None:
        raise ValueError("Invalid report asset")
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Invalid findings")
    identities: set[str] = set()
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Invalid finding")
        identity = finding.get("id")
        code, page = finding.get("code"), finding.get("page")
        if (not isinstance(identity, str) or len(identity) != 64
                or any(char not in "0123456789abcdef" for char in identity)
                or identity in identities):
            raise ValueError("Invalid finding id")
        try:
            expected = fingerprint({"asset": asset, "page": page, "code": code})
        except ValueError:
            raise ValueError("Invalid finding") from None
        if identity != expected:
            raise ValueError("Invalid finding id")
        identities.add(identity)
    return identities


def prioritize(base: dict, rules: Path | None = None) -> dict:
    """Return a report copy with every fully matched remediation group."""
    identities = _finding_identity_set(base)
    if set(base) != {"version", "asset", "findings"}:
        raise ValueError("Invalid report")
    findings = base["findings"]
    by_code: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        code = finding.get("code")
        score = finding.get("score")
        if (not isinstance(code, str) or code not in CATALOG
                or not isinstance(score, (int, float)) or isinstance(score, bool)
                or not math.isfinite(score)):
            raise ValueError("Invalid finding")
        by_code.setdefault(code, []).append(finding)

    groups: list[dict[str, Any]] = []
    for rule in _read_rules(rules):
        if not all(code in by_code for code in rule["requires"]):
            continue
        members = [finding for code in rule["requires"] for finding in by_code[code]]
        groups.append({
            "id": rule["id"],
            "title": rule["title"],
            "ids": sorted(finding["id"] for finding in members),
            "score": max(finding["score"] for finding in members),
            "fix": rule["fix"],
        })
    groups.sort(key=lambda group: (-group["score"], group["id"]))
    result = {"version": base["version"], "asset": base["asset"], "findings": findings, "groups": groups}
    return result


def diff(old: dict, new: dict) -> dict[str, list[str]]:
    """Compare finding identities from two reports of the same asset/version."""
    old_ids = _finding_identity_set(old)
    new_ids = _finding_identity_set(new)
    if old["asset"] != new["asset"]:
        raise ValueError("Reports must use the same asset")
    if old["version"] != new["version"]:
        raise ValueError("Reports must use the same version")
    return {
        "new": sorted(new_ids - old_ids),
        "resolved": sorted(old_ids - new_ids),
        "unchanged": sorted(old_ids & new_ids),
    }
