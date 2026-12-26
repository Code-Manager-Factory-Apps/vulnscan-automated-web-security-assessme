"""Report formatters (JSON, Markdown, HTML, SARIF 2.1.0) for VulnScan."""

from __future__ import annotations

import html
import json
import math
from typing import Any

from . import __version__
from .core import severity as _score_to_severity

_REDACTED = "[redacted]"
_SEVERITIES = ("critical", "high", "medium", "low")
_SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
_SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_HTML_STYLE = """\
:root {
  color-scheme: light;
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --critical-bg: #fef2f2;
  --critical-fg: #991b1b;
  --critical-bd: #fca5a5;
  --high-bg: #fff7ed;
  --high-fg: #9a3412;
  --high-bd: #fdba74;
  --medium-bg: #fefce8;
  --medium-fg: #854d0e;
  --medium-bd: #fde047;
  --low-bg: #f0f9ff;
  --low-fg: #075985;
  --low-bd: #7dd3fc;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  line-height: 1.5;
  color: var(--text);
  background: var(--bg);
}
main {
  max-width: 1120px;
  margin: 0 auto;
  padding: 24px;
}
header {
  border-bottom: 1px solid var(--border);
  padding-bottom: 16px;
  margin-bottom: 24px;
}
h1, h2, h3 { margin: 0 0 8px; line-height: 1.25; }
h1 { font-size: 1.625rem; }
h2 { font-size: 1.25rem; margin-top: 24px; }
h3 { font-size: 1rem; }
p { margin: 0 0 8px; }
.meta { color: var(--muted); font-size: 0.875rem; }
.summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px;
  margin: 16px 0 24px;
}
.stat {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px;
}
.stat-label { font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }
.stat-value { font-size: 1.375rem; font-weight: 700; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 16px;
  margin-bottom: 12px;
  break-inside: avoid;
}
.card-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 8px;
  margin-bottom: 8px;
}
.severity {
  display: inline-block;
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--border);
}
.severity-critical { background: var(--critical-bg); color: var(--critical-fg); border-color: var(--critical-bd); }
.severity-high { background: var(--high-bg); color: var(--high-fg); border-color: var(--high-bd); }
.severity-medium { background: var(--medium-bg); color: var(--medium-fg); border-color: var(--medium-bd); }
.severity-low { background: var(--low-bg); color: var(--low-fg); border-color: var(--low-bd); }
dl {
  display: grid;
  grid-template-columns: max-content 1fr;
  gap: 4px 16px;
  margin: 8px 0 0;
  font-size: 0.875rem;
}
dt { font-weight: 600; color: var(--muted); }
dd { margin: 0; overflow-wrap: anywhere; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.85em;
}
@media (max-width: 639px) {
  main { padding: 12px; }
}
@media print {
  body { background: #ffffff; color: #000000; }
  main { max-width: none; padding: 0; }
  .card, .stat { border-color: #999999; }
}"""


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value) > 0


def _validate_finding(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("Invalid finding")
    required = {
        "id", "code", "page", "title", "fix", "refs",
        "evidence", "impact", "confidence", "score", "severity",
    }
    if not required.issubset(item.keys()):
        raise ValueError("Invalid finding")
    for key in ("id", "code", "page", "title", "fix"):
        if not _is_nonempty_str(item[key]):
            raise ValueError("Invalid finding")
    if not isinstance(item["evidence"], str):
        raise ValueError("Invalid finding")
    refs = item["refs"]
    if not isinstance(refs, list) or not all(_is_nonempty_str(ref) for ref in refs):
        raise ValueError("Invalid finding")
    for key in ("impact", "confidence", "score"):
        if not _is_number(item[key]):
            raise ValueError("Invalid finding")
    sev = item["severity"]
    if not isinstance(sev, str) or sev not in _SEVERITIES:
        raise ValueError("Invalid finding")
    return {
        "id": item["id"],
        "code": item["code"],
        "page": item["page"],
        "title": item["title"],
        "fix": item["fix"],
        "refs": list(refs),
        "evidence": _REDACTED,
        "impact": item["impact"],
        "confidence": item["confidence"],
        "score": item["score"],
        "severity": sev,
    }


def _validate_group(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("Invalid group")
    if not {"id", "title", "ids", "score", "fix"}.issubset(item.keys()):
        raise ValueError("Invalid group")
    for key in ("id", "title", "fix"):
        if not _is_nonempty_str(item[key]):
            raise ValueError("Invalid group")
    ids = item["ids"]
    if not isinstance(ids, list) or not all(_is_nonempty_str(fid) for fid in ids):
        raise ValueError("Invalid group")
    if not _is_number(item["score"]):
        raise ValueError("Invalid group")
    return {
        "id": item["id"],
        "title": item["title"],
        "ids": list(ids),
        "score": item["score"],
        "fix": item["fix"],
    }


def _validate_report(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise ValueError("Invalid report")
    allowed = {"version", "asset", "findings", "groups"}
    if not {"version", "asset", "findings"}.issubset(report.keys()) or not set(report.keys()).issubset(allowed):
        raise ValueError("Invalid report")
    version = report["version"]
    if isinstance(version, bool) or version != 1:
        raise ValueError("Invalid report")
    if not _is_nonempty_str(report["asset"]):
        raise ValueError("Invalid report")
    raw_findings = report["findings"]
    if not isinstance(raw_findings, list):
        raise ValueError("Invalid report")
    findings = [_validate_finding(item) for item in raw_findings]

    raw_groups = report.get("groups", [])
    if not isinstance(raw_groups, list):
        raise ValueError("Invalid report")
    groups = [_validate_group(item) for item in raw_groups]

    return {
        "version": 1,
        "asset": report["asset"],
        "findings": findings,
        "groups": groups,
    }


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {sev: 0 for sev in _SEVERITIES}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def _md_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _render_markdown(report: dict[str, Any]) -> str:
    counts = _severity_counts(report["findings"])
    lines: list[str] = [
        f"# VulnScan Report: {_md_escape(report['asset'])}",
        "",
        (
            f"- Findings: {len(report['findings'])} "
            f"(critical: {counts['critical']}, high: {counts['high']}, "
            f"medium: {counts['medium']}, low: {counts['low']})"
        ),
        f"- Remediation groups: {len(report['groups'])}",
        "",
        "## What to Fix First",
        "",
    ]

    if report["groups"]:
        for group in report["groups"]:
            group_sev = _score_to_severity(group["score"])
            lines.extend([
                f"### {_md_escape(group['title'])} (`{_md_escape(group['id'])}`)",
                f"- Severity: {group_sev} (score: {group['score']})",
                f"- Remediation: {_md_escape(group['fix'])}",
                f"- Findings: {', '.join(_md_escape(fid) for fid in group['ids'])}",
                "",
            ])
    else:
        lines.extend(["No remediation groups triggered.", ""])

    lines.extend(["## Findings", ""])
    if not report["findings"]:
        lines.extend(["No findings recorded.", ""])
    for finding in report["findings"]:
        refs = ", ".join(_md_escape(ref) for ref in finding["refs"]) or "none"
        lines.extend([
            f"### {_md_escape(finding['title'])}",
            f"- ID: `{_md_escape(finding['id'])}`",
            f"- Code: `{_md_escape(finding['code'])}`",
            (
                f"- Severity: {finding['severity']} "
                f"(score: {finding['score']}, impact: {finding['impact']}, "
                f"confidence: {finding['confidence']})"
            ),
            f"- Page: `{_md_escape(finding['page'])}`",
            f"- References: {refs}",
            f"- Evidence: `{_REDACTED}`",
            f"- Remediation: {_md_escape(finding['fix'])}",
            "",
        ])
    return "\n".join(lines).rstrip() + "\n"


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _render_html(report: dict[str, Any]) -> str:
    counts = _severity_counts(report["findings"])
    asset_escaped = _esc(report["asset"])

    stats_html = "".join(
        f'<div class="stat"><div class="stat-label">{_esc(label)}</div>'
        f'<div class="stat-value">{value}</div></div>'
        for label, value in (
            ("Findings", len(report["findings"])),
            ("Groups", len(report["groups"])),
            ("Critical", counts["critical"]),
            ("High", counts["high"]),
            ("Medium", counts["medium"]),
            ("Low", counts["low"]),
        )
    )

    if report["groups"]:
        priorities_items = []
        for group in report["groups"]:
            group_sev = _score_to_severity(group["score"])
            ids_html = ", ".join(f"<code>{_esc(fid)}</code>" for fid in group["ids"])
            priorities_items.append(
                "<article class=\"card\">"
                "<div class=\"card-head\">"
                f"<h3>{_esc(group['title'])}</h3>"
                f"<span class=\"severity severity-{_esc(group_sev)}\">{_esc(group_sev)}</span>"
                "</div>"
                "<dl>"
                f"<dt>Group ID</dt><dd><code>{_esc(group['id'])}</code></dd>"
                f"<dt>Score</dt><dd>{_esc(group['score'])}</dd>"
                f"<dt>Fix</dt><dd>{_esc(group['fix'])}</dd>"
                f"<dt>Finding IDs</dt><dd>{ids_html}</dd>"
                "</dl>"
                "</article>"
            )
        priorities_body = "".join(priorities_items)
    else:
        priorities_body = "<p class=\"meta\">No remediation groups triggered.</p>"

    if report["findings"]:
        findings_items = []
        for finding in report["findings"]:
            sev = finding["severity"]
            refs_html = ", ".join(_esc(ref) for ref in finding["refs"]) or "none"
            findings_items.append(
                "<article class=\"card\">"
                "<div class=\"card-head\">"
                f"<h3>{_esc(finding['title'])}</h3>"
                f"<span class=\"severity severity-{_esc(sev)}\">{_esc(sev)}</span>"
                "</div>"
                "<dl>"
                f"<dt>ID</dt><dd><code>{_esc(finding['id'])}</code></dd>"
                f"<dt>Code</dt><dd><code>{_esc(finding['code'])}</code></dd>"
                f"<dt>Page</dt><dd><code>{_esc(finding['page'])}</code></dd>"
                f"<dt>Score</dt><dd>{_esc(finding['score'])} "
                f"(impact {_esc(finding['impact'])}, confidence {_esc(finding['confidence'])})</dd>"
                f"<dt>References</dt><dd>{refs_html}</dd>"
                f"<dt>Evidence</dt><dd><code>{_REDACTED}</code></dd>"
                f"<dt>Remediation</dt><dd>{_esc(finding['fix'])}</dd>"
                "</dl>"
                "</article>"
            )
        findings_body = "".join(findings_items)
    else:
        findings_body = "<p class=\"meta\">No findings recorded.</p>"

    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>VulnScan Report - {asset_escaped}</title>\n"
        f"<style>\n{_HTML_STYLE}\n</style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        "<header>\n"
        f"<h1>VulnScan Report: {asset_escaped}</h1>\n"
        f"<p class=\"meta\">Schema v{_esc(report['version'])} | Scanner v{_esc(__version__)}</p>\n"
        "</header>\n"
        f"<section class=\"summary\" aria-label=\"Summary\">{stats_html}</section>\n"
        f"<section id=\"priorities\"><h2>What to Fix First</h2>{priorities_body}</section>\n"
        f"<section id=\"findings\"><h2>Findings</h2>{findings_body}</section>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def _render_sarif(report: dict[str, Any]) -> str:
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for finding in report["findings"]:
        code = finding["code"]
        if code not in rule_indices:
            rule_indices[code] = len(rules)
            rules.append({
                "id": code,
                "name": finding["title"],
                "shortDescription": {"text": finding["title"]},
                "fullDescription": {"text": finding["fix"]},
                "help": {"text": finding["fix"]},
                "properties": {
                    "refs": list(finding["refs"]),
                    "tags": list(finding["refs"]),
                },
            })

        results.append({
            "ruleId": code,
            "ruleIndex": rule_indices[code],
            "level": _SARIF_LEVELS[finding["severity"]],
            "message": {
                "text": (
                    f"{finding['title']} on {finding['page']}: "
                    f"{finding['fix']} (evidence: {_REDACTED})"
                ),
            },
            "locations": [
                {
                    "logicalLocations": [
                        {
                            "name": finding["page"],
                            "fullyQualifiedName": f"{report['asset']}/{finding['page']}",
                            "kind": "resource",
                        }
                    ]
                }
            ],
            "fingerprints": {
                "vulnscan/v1": finding["id"],
            },
            "partialFingerprints": {
                "primaryLocationLineHash": finding["id"],
            },
            "properties": {
                "asset": report["asset"],
                "page": finding["page"],
                "code": code,
                "severity": finding["severity"],
                "score": finding["score"],
                "impact": finding["impact"],
                "confidence": finding["confidence"],
                "refs": list(finding["refs"]),
                "evidence": _REDACTED,
            },
        })

    sarif_doc = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnScan",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "asset": report["asset"],
                    "version": report["version"],
                    "groups": report["groups"],
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def render(report: dict) -> dict[str, str]:
    """Render a prioritized report into json, md, html, and sarif strings."""
    clean = _validate_report(report)
    return {
        "json": json.dumps(clean, indent=2),
        "md": _render_markdown(clean),
        "html": _render_html(clean),
        "sarif": _render_sarif(clean),
    }
