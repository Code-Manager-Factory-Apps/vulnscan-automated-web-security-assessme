"""Tests for VulnScan report rendering (JSON, Markdown, HTML, SARIF 2.1.0)."""

from __future__ import annotations

import json
from html.parser import HTMLParser
import pytest

from vulnscan.core import normalize
from vulnscan.reports import render


class _StructureParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.ids: set[str] = set()
        self.severity_classes: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        self.tags.append((tag, attr_map))
        if attr_map.get("id"):
            self.ids.add(attr_map["id"] or "")
        classes = (attr_map.get("class") or "").split()
        if "severity" in classes:
            self.severity_classes.append(attr_map.get("class") or "")


def _sample_prioritized_report() -> dict:
    base = normalize({
        "asset": "portal-app",
        "items": [
            {"code": "privacy", "page": "login", "evidence": "API_KEY=supersecret123"},
            {"code": "logging", "page": "login", "evidence": "missing audit log"},
            {"code": "training", "page": "admin", "evidence": "stale training"},
        ],
    })
    base["groups"] = [
        {
            "id": "exposure-audit-gap",
            "title": "Sensitive exposure without security logging",
            "ids": sorted([base["findings"][0]["id"], base["findings"][1]["id"]]),
            "score": base["findings"][0]["score"],
            "fix": "Remove exposed secrets and enable security logging on authentication endpoints.",
        }
    ]
    return base


def test_render_parses_json_sarif_html_and_verifies_counts_and_refs() -> None:
    report = _sample_prioritized_report()
    outputs = render(report)

    assert set(outputs.keys()) == {"json", "md", "html", "sarif"}
    assert all(isinstance(v, str) and len(v) > 0 for v in outputs.values())

    # 1. JSON format
    parsed_json = json.loads(outputs["json"])
    assert parsed_json == report
    assert len(parsed_json["findings"]) == 3
    assert len(parsed_json["groups"]) == 1

    # 2. SARIF 2.1.0 format
    parsed_sarif = json.loads(outputs["sarif"])
    assert parsed_sarif["version"] == "2.1.0"
    assert len(parsed_sarif["runs"]) == 1
    run = parsed_sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "VulnScan"
    assert driver["version"] == "1.0.0"

    rules = driver["rules"]
    results = run["results"]
    assert len(rules) == 3
    assert len(results) == 3

    rules_by_id = {rule["id"]: rule for rule in rules}
    assert set(rules_by_id.keys()) == {"privacy", "logging", "training"}
    assert rules_by_id["privacy"]["properties"]["refs"] == ["CWE-200"]
    assert rules_by_id["logging"]["properties"]["refs"] == ["CWE-778"]
    assert rules_by_id["training"]["properties"]["refs"] == ["CWE-693"]

    for finding, result in zip(report["findings"], results):
        assert result["ruleId"] == finding["code"]
        assert rules[result["ruleIndex"]]["id"] == finding["code"]
        assert result["fingerprints"]["vulnscan/v1"] == finding["id"]
        assert result["partialFingerprints"]["primaryLocationLineHash"] == finding["id"]
        logical = result["locations"][0]["logicalLocations"][0]
        assert logical["name"] == finding["page"]
        assert logical["fullyQualifiedName"] == f"portal-app/{finding['page']}"
        assert logical["kind"] == "resource"
        assert result["properties"]["refs"] == finding["refs"]
        assert result["properties"]["evidence"] == "[redacted]"

    assert results[0]["level"] == "error"    # high (8.1)
    assert results[1]["level"] == "warning"  # medium (4.0)
    assert results[2]["level"] == "note"     # low (2.8)

    # 3. HTML format
    parser = _StructureParser()
    parser.feed(outputs["html"])
    tag_names = [tag for tag, _ in parser.tags]
    assert "main" in tag_names
    assert "script" not in tag_names
    assert "img" not in tag_names
    assert not any(tag == "link" for tag in tag_names)
    assert {"priorities", "findings"}.issubset(parser.ids)
    # 1 group severity badge + 3 finding severity badges
    assert len(parser.severity_classes) == 4
    assert "max-width: 1120px;" in outputs["html"]
    assert "padding: 24px;" in outputs["html"]
    assert "@media (max-width: 639px)" in outputs["html"]
    assert "padding: 12px;" in outputs["html"]
    assert "@media print" in outputs["html"]
    for ref in ("CWE-200", "CWE-778", "CWE-693"):
        assert ref in outputs["html"]
        assert ref in outputs["md"]

    # 4. Markdown format
    assert "# VulnScan Report: portal-app" in outputs["md"]
    assert "## What to Fix First" in outputs["md"]
    assert "## Findings" in outputs["md"]
    assert "Findings: 3 (critical: 0, high: 1, medium: 1, low: 1)" in outputs["md"]
    assert "Remediation groups: 1" in outputs["md"]


def test_escaping_and_redaction_in_every_format() -> None:
    secret = "API_KEY=supersecret123"
    xss = '<script>alert("xss")</script>'
    report = {
        "version": 1,
        "asset": f"app-{xss}",
        "findings": [
            {
                "id": "f" * 64,
                "code": "privacy",
                "page": f"page-{xss}",
                "title": f"Title {xss} & 'quote'",
                "fix": f"Fix {xss}",
                "refs": ["CWE-200"],
                "evidence": secret,
                "impact": 9,
                "confidence": 0.9,
                "score": 8.1,
                "severity": "high",
            }
        ],
        "groups": [
            {
                "id": "grp-1",
                "title": f"Group {xss}",
                "ids": ["f" * 64],
                "score": 8.1,
                "fix": f"Group fix {xss}",
            }
        ],
    }

    outputs = render(report)
    for fmt, content in outputs.items():
        assert secret not in content, f"Secret leaked in {fmt}"
        assert "[redacted]" in content, f"Redaction marker missing in {fmt}"

    assert "<script>" not in outputs["html"]
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in outputs["html"]
    assert "&amp; &#x27;quote&#x27;" in outputs["html"]
    assert "<script>" not in outputs["md"]
    assert "&lt;script&gt;" in outputs["md"]


def test_render_accepts_empty_groups_and_unprioritized_normalize_output() -> None:
    base = normalize({
        "asset": "clean-app",
        "items": [{"code": "review", "page": "home", "evidence": "ok"}],
    })
    outputs = render(base)
    parsed_json = json.loads(outputs["json"])
    assert parsed_json["groups"] == []
    assert "No remediation groups triggered." in outputs["md"]
    assert "No remediation groups triggered." in outputs["html"]


@pytest.mark.parametrize(
    "bad_report",
    [
        "not-a-dict",
        {},
        {"version": 2, "asset": "app", "findings": []},
        {"version": True, "asset": "app", "findings": []},
        {"version": 1, "asset": "", "findings": []},
        {"version": 1, "asset": "app", "findings": [], "extra": "secret-leak"},
        {"version": 1, "asset": "app", "findings": ["bad"]},
        {
            "version": 1,
            "asset": "app",
            "findings": [
                {
                    "id": "1",
                    "code": "privacy",
                    "page": "home",
                    "title": "T",
                    "fix": "F",
                    "refs": ["CWE-200"],
                    "evidence": "x",
                    "impact": 5,
                    "confidence": 0.5,
                    "score": float("nan"),
                    "severity": "low",
                }
            ],
        },
        {"version": 1, "asset": "app", "findings": [], "groups": [{"id": "g"}]},
    ],
)
def test_render_rejects_invalid_reports_with_static_messages(bad_report: object) -> None:
    with pytest.raises(ValueError) as exc_info:
        render(bad_report)  # type: ignore[arg-type]
    assert "secret-leak" not in str(exc_info.value)
