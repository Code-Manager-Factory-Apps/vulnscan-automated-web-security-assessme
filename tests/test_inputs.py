import json
from pathlib import Path

import pytest

from vulnscan.core import normalize
from vulnscan.demo import sample
from vulnscan.inputs import load


def _job(asset: str = "site-a", code: str = "privacy", page: str = "home", evidence: str = "ok") -> dict:
    return {
        "asset": asset,
        "items": [{"code": code, "page": page, "evidence": evidence}],
    }


def test_demo_samples_normalize_to_six_findings_with_redacted_secret():
    base_raw = sample()
    changed_raw = sample("changed")

    assert base_raw == sample("base")
    assert base_raw["asset"] == changed_raw["asset"]

    assert any("API_KEY=supersecret123" in item["evidence"] for item in base_raw["items"])
    assert any("API_KEY=supersecret123" in item["evidence"] for item in changed_raw["items"])

    base_norm = normalize(base_raw)
    changed_norm = normalize(changed_raw)

    assert len(base_norm["findings"]) == 6
    assert len(changed_norm["findings"]) == 6
    assert "supersecret123" not in repr(base_norm)
    assert "supersecret123" not in repr(changed_norm)

    base_ids = {finding["id"] for finding in base_norm["findings"]}
    changed_ids = {finding["id"] for finding in changed_norm["findings"]}
    assert len(base_ids & changed_ids) == 5
    assert len(base_ids - changed_ids) == 1
    assert len(changed_ids - base_ids) == 1


def test_demo_sample_returns_fresh_copy_and_rejects_bad_variant():
    first = sample("base")
    first["items"].pop()
    assert len(sample("base")["items"]) == 6

    with pytest.raises(ValueError, match="Invalid variant"):
        sample("other")


def test_load_accepts_single_object_and_batch_yaml_json_subset(tmp_path):
    single_path = tmp_path / "single.json"
    single_job = _job("alpha-app")
    single_path.write_text(json.dumps(single_job), encoding="utf-8")
    assert load(single_path) == [single_job]

    batch_path = tmp_path / "jobs.yaml"
    batch_jobs = [_job(f"app-{index}") for index in range(50)]
    batch_path.write_text(json.dumps({"jobs": batch_jobs}), encoding="utf-8")
    assert load(batch_path) == batch_jobs


def test_load_rejects_duplicate_keys_at_all_levels(tmp_path):
    top_dup = tmp_path / "top_dup.json"
    top_dup.write_text(
        '{"asset": "site-a", "asset": "site-b", "items": [{"code": "privacy", "page": "home", "evidence": "x"}]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate key"):
        load(top_dup)

    item_dup = tmp_path / "item_dup.json"
    item_dup.write_text(
        '{"jobs": [{"asset": "site-a", "items": [{"code": "privacy", "code": "logging", "page": "home", "evidence": "x"}]}]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate key"):
        load(item_dup)


def test_load_rejects_duplicate_assets_and_bad_job_counts(tmp_path):
    dup_asset = tmp_path / "dup_asset.json"
    dup_asset.write_text(
        json.dumps({"jobs": [_job("same-site", page="a"), _job("same-site", page="b")]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate asset"):
        load(dup_asset)

    empty_jobs = tmp_path / "empty.json"
    empty_jobs.write_text(json.dumps({"jobs": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid job count"):
        load(empty_jobs)

    too_many = tmp_path / "too_many.json"
    too_many.write_text(
        json.dumps({"jobs": [_job(f"app-{index}") for index in range(51)]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid job count"):
        load(too_many)


def test_load_rejects_oversized_malformed_and_invalid_inputs(tmp_path):
    oversized = tmp_path / "big.json"
    oversized.write_bytes(b" " * (2 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="Input file too large"):
        load(oversized)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text('{"secret_marker": "leaked_token"', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON") as exc_info:
        load(bad_json)
    assert "leaked_token" not in str(exc_info.value)

    nan_json = tmp_path / "nan.json"
    nan_json.write_text('{"asset": "site-a", "items": [{"code": "privacy", "page": "home", "evidence": NaN}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load(nan_json)

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="Invalid UTF-8"):
        load(bad_utf8)

    extra_key = tmp_path / "extra.json"
    extra_key.write_text(json.dumps({"jobs": [_job()], "extra": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid input"):
        load(extra_key)

    invalid_inner = tmp_path / "inner.json"
    invalid_inner.write_text(json.dumps({"jobs": [_job(asset="INVALID_ASSET")]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid asset"):
        load(invalid_inner)

    with pytest.raises(ValueError, match="Invalid path"):
        load("not-a-path")  # type: ignore[arg-type]

    with pytest.raises(FileNotFoundError):
        load(Path(tmp_path / "missing.json"))
