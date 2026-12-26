# VulnScan

VulnScan is an offline, assessment-only pipeline for validating supplied observations, grouping related remediation work, and exporting reports. It does not connect to targets or perform discovery or probing. Use it only with observations from systems you own or are explicitly authorized to assess.

## Requirements

- Python 3.10 or newer
- Standard library only

No network access, scanner binaries, or third-party packages are used. The current release accepts JSON input (a JSON subset of YAML is valid JSON); it does not fetch or parse general YAML files.

## Quick start

Run the bundled synthetic example and write JSON, Markdown, HTML, and SARIF reports:

```sh
python3 -m vulnscan scan --demo --out reports
```

The command writes `reports/demo-app/report.json`, `report.md`, `report.html`, `report.sarif`, and then `completion.json`. The demo includes deliberately sensitive-looking evidence; evidence is replaced with `[redacted]` during normalization before reports are created.

Write machine-readable report data to standard output:

```sh
python3 -m vulnscan scan --demo --json-out --quiet
```

Create the changed demo variant and compare the resulting JSON reports:

```sh
python3 -m vulnscan scan --demo --variant changed --out changed-reports
python3 -m vulnscan diff reports/demo-app/report.json changed-reports/demo-app/report.json --json-out
```

For CI, `--quiet` suppresses progress messages. `--json-out` prints a JSON array of prioritized reports for scan, or a JSON object with `new`, `resolved`, and `unchanged` ID arrays for diff. Successful commands exit 0, invalid commands or data exit 2, and file I/O failures exit 1.

## Offline observation input

Provide either one raw job or a batch of jobs. The file must be UTF-8 JSON and no larger than 2 MiB. A batch accepts 1–50 jobs with unique asset labels; each job must contain 1–1000 unique findings.

```json
{
  "jobs": [
    {
      "asset": "payments-api",
      "items": [
        {"code": "privacy", "page": "env", "evidence": "API_KEY=example"},
        {"code": "review", "page": "admin", "evidence": "Review record missing"}
      ]
    }
  ]
}
```

Run the batch with:

```sh
python3 -m vulnscan scan --config jobs.json --out reports --resume
```

Asset and page labels are opaque public identifiers matching lowercase letters, digits, and hyphens, beginning with a letter. Finding codes are `privacy`, `logging`, `retention`, `review`, `training`, or `inventory`. Each input item has exactly `code`, `page`, and `evidence`; each job has exactly `asset` and `items`. Evidence can be at most 4096 characters and is discarded wholesale in favor of `[redacted]`. Do not put credentials or other secrets in labels or rule text.

## Commands

```text
python3 -m vulnscan --help
python3 -m vulnscan scan (--demo | --config PATH) [--variant base|changed]
    [--rules PATH] [--out DIR] [--resume] [--quiet] [--json-out]
python3 -m vulnscan diff OLD NEW [--quiet] [--json-out]
```

`scan` validates and normalizes input, applies trusted remediation groups, and writes all four formats beneath `DIR/ASSET/`. `completion.json` is written last and records the package version, a digest of the prioritized normalized data, a digest of the selected rule file, and hashes of each output. With `--resume`, VulnScan reuses an asset only when the version and digests match and every expected output exists with its recorded hash; otherwise it regenerates that asset's reports. This is per asset, so intact assets in a batch can be reused independently.

`diff` reads two JSON report files and compares finding IDs. Both reports must be valid reports for the same asset and model version. Group changes are not included in the finding diff.

## Rules

Rules are trusted, public JSON metadata. The default is the bundled `vulnscan/groups.json`. A custom file is a JSON array of 1–100 rules, each with a unique lowercase `id`, a non-empty `title`, a non-empty `fix`, and a non-empty `requires` list of unique finding codes. A group is emitted only when all required codes occur in the same asset report. Group text is included in output, so keep it free of private data.

Example rule:

```json
[
  {
    "id": "privacy-review",
    "title": "Sensitive exposure needs review",
    "requires": ["privacy", "review"],
    "fix": "Remove exposed sensitive data and record an owner-approved security review."
  }
]
```

Run it with `python3 -m vulnscan scan --demo --rules my-rules.json`.

## Authorization and scope

This release is offline only. `--target`, `--i-own-this`, and `--allowlist` are explicitly unsupported and rejected before file access; `--help` identifies them as unsupported. No host is contacted, and no authorization flag enables live scanning. The pipeline does not implement exploitation, login attempts, credential guessing, state-changing requests, rate limiting, crawling, or target discovery. It validates supplied observations and produces redacted reports; it is not a scanner and does not establish that an asset is secure.
