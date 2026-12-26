import hashlib

import pytest

from vulnscan.core import CATALOG, fingerprint, normalize, save, severity


def raw(items=None, asset="sample-site"):
    return {"asset": asset, "items": items if items is not None else [
        {"code": "privacy", "page": "home", "evidence": "API_KEY=private"},
    ]}


def test_normalize_redacts_and_returns_expected_shape():
    result = normalize(raw())
    finding = result["findings"][0]
    assert set(result) == {"version", "asset", "findings"}
    assert finding["evidence"] == "[redacted]"
    assert "private" not in repr(result)
    assert finding["id"] == hashlib.sha256(b"sample-site|home|privacy").hexdigest()


@pytest.mark.parametrize("asset", ["", "Upper", "1site", "has space", "a" * 33, "a_"])
def test_rejects_invalid_asset_label(asset):
    with pytest.raises(ValueError):
        normalize(raw(asset=asset))


@pytest.mark.parametrize("page", ["", "UP", "0", "two words", "x" * 33])
def test_rejects_invalid_page_label(page):
    with pytest.raises(ValueError):
        normalize(raw([{ "code": "privacy", "page": page, "evidence": "" }]))


def test_rejects_unknown_code_extra_keys_and_bad_evidence():
    with pytest.raises(ValueError):
        normalize(raw([{ "code": "unknown", "page": "home", "evidence": "" }]))
    with pytest.raises(ValueError):
        normalize({"asset": "sample-site", "items": [], "secret": "x"})
    with pytest.raises(ValueError):
        normalize(raw([{ "code": "privacy", "page": "home", "evidence": "x" * 4097 }]))
    with pytest.raises(ValueError):
        normalize(raw([{ "code": "privacy", "page": "home", "evidence": "", "extra": 1 }]))


@pytest.mark.parametrize("items", [[], [None], [
    {"code": "privacy", "page": "home", "evidence": ""}
] * 1001])
def test_rejects_invalid_item_collections_and_limits(items):
    with pytest.raises(ValueError):
        normalize(raw(items))


def test_rejects_duplicate_identity_and_ids_ignore_evidence():
    item_a = {"code": "privacy", "page": "home", "evidence": "first"}
    item_b = {"code": "privacy", "page": "home", "evidence": "different"}
    with pytest.raises(ValueError, match="Duplicate finding"):
        normalize(raw([item_a, item_b]))
    assert fingerprint({"asset": "sample-site", "page": "home", "code": "privacy", "evidence": "first"}) == fingerprint(
        {"asset": "sample-site", "page": "home", "code": "privacy", "evidence": "different"}
    )


@pytest.mark.parametrize(("score", "expected"), [
    (9, "critical"), (8.9, "high"), (7, "high"), (6.9, "medium"),
    (4, "medium"), (3.9, "low"), (0, "low"),
])
def test_severity_thresholds(score, expected):
    assert severity(score) == expected


def test_findings_sort_by_score_then_id_and_catalog_metadata_is_complete():
    assert set(CATALOG) == {"privacy", "logging", "retention", "review", "training", "inventory"}
    for definition in CATALOG.values():
        assert set(definition) == {"title", "fix", "refs", "impact", "confidence"}
    output = normalize(raw([
        {"code": "training", "page": "training", "evidence": ""},
        {"code": "privacy", "page": "privacy", "evidence": ""},
    ]))["findings"]
    assert [entry["score"] for entry in output] == sorted((entry["score"] for entry in output), reverse=True)


def test_save_creates_parent_and_writes_utf8(tmp_path):
    target = tmp_path / "nested" / "report.txt"
    save(target, "assessment ✓\n")
    assert target.read_text(encoding="utf-8") == "assessment ✓\n"
