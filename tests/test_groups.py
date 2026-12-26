import json

import pytest

from vulnscan.core import normalize
from vulnscan.groups import diff, prioritize


def report(asset="sample-site", entries=()):
    return normalize({
        "asset": asset,
        "items": [
            {"code": code, "page": page, "evidence": "private evidence"}
            for code, page in entries
        ],
    })


def test_bundled_rules_group_privacy_and_retention_deterministically():
    source = report(entries=[("retention", "policy"), ("privacy", "home")])
    result = prioritize(source)
    repeated = prioritize(source)
    assert result == repeated
    assert [group["id"] for group in result["groups"]] == ["privacy-retention"]
    group = result["groups"][0]
    expected_ids = sorted(finding["id"] for finding in source["findings"])
    assert group["ids"] == expected_ids
    assert group["score"] == max(finding["score"] for finding in source["findings"])
    assert set(group) == {"id", "title", "ids", "score", "fix"}
    assert "private evidence" not in repr(result)
    assert "groups" not in source


def test_group_excluded_if_any_required_member_is_missing():
    source = report(entries=[("privacy", "home"), ("logging", "audit"), ("review", "config")])
    result = prioritize(source)
    assert [group["id"] for group in result["groups"]] == ["logging-review"]


def test_custom_rules_are_validated_and_use_all_matching_finding_ids(tmp_path):
    path = tmp_path / "custom.json"
    path.write_text(json.dumps([{
        "id": "privacy-pages",
        "title": "Review privacy findings",
        "requires": ["privacy"],
        "fix": "Review and remove sensitive public data.",
    }]), encoding="utf-8")
    source = report(entries=[("privacy", "home"), ("privacy", "account")])
    group = prioritize(source, path)["groups"][0]
    assert group["ids"] == sorted(finding["id"] for finding in source["findings"])

    bad_rules = [
        [{"id": "bad id", "title": "x", "requires": ["privacy"], "fix": "x"}],
        [{"id": "custom", "title": "x", "requires": ["unknown"], "fix": "x"}],
        [{"id": "custom", "title": "x", "requires": ["privacy", "privacy"], "fix": "x"}],
        [{"id": "custom", "title": "x", "requires": ["privacy"], "fix": "x", "extra": 1}],
        [{"id": "custom", "title": " ", "requires": ["privacy"], "fix": "x"}],
    ]
    for data in bad_rules:
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(ValueError):
            prioritize(source, path)


def test_invalid_or_missing_custom_rules_raise_static_value_error(tmp_path):
    with pytest.raises(ValueError, match="Invalid rules"):
        prioritize(report(entries=[("privacy", "home")]), tmp_path / "missing.json")
    path = tmp_path / "broken.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid rules"):
        prioritize(report(entries=[("privacy", "home")]), path)


def test_diff_returns_all_three_sorted_identity_sets():
    old = report(entries=[("privacy", "home"), ("logging", "audit")])
    new = report(entries=[("privacy", "home"), ("retention", "policy")])
    result = diff(old, new)
    old_by_code = {finding["code"]: finding["id"] for finding in old["findings"]}
    new_by_code = {finding["code"]: finding["id"] for finding in new["findings"]}
    assert result == {
        "new": [new_by_code["retention"]],
        "resolved": [old_by_code["logging"]],
        "unchanged": [old_by_code["privacy"]],
    }
    assert diff(old, old) == {
        "new": [], "resolved": [], "unchanged": sorted(old_by_code.values()),
    }


@pytest.mark.parametrize("field,value", [("asset", "other-site"), ("version", 2)])
def test_diff_refuses_cross_asset_or_version_comparison(field, value):
    old = report(entries=[("privacy", "home")])
    new = dict(old)
    new[field] = value
    with pytest.raises(ValueError):
        diff(old, new)


def test_diff_rejects_duplicate_or_malformed_report_ids():
    source = report(entries=[("privacy", "home")])
    malformed = {**source, "findings": [source["findings"][0], source["findings"][0]]}
    with pytest.raises(ValueError):
        diff(source, malformed)
    malformed = {**source, "findings": [{**source["findings"][0], "id": "not-an-id"}]}
    with pytest.raises(ValueError):
        diff(source, malformed)
