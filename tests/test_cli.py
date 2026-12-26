"""Independent CLI acceptance tests for VulnScan."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent

_AUDIT_RUNNER = """\
import os
import runpy
import sys

_socket_events = []


def _deny_network(event, _args):
    if event.startswith(("socket.", "urllib.", "http.client.")):
        _socket_events.append(event)
        raise RuntimeError(f"Network access denied in CLI test: {event}")


sys.addaudithook(_deny_network)
sys.argv = ["vulnscan", *sys.argv[1:]]
try:
    runpy.run_module("vulnscan", run_name="__main__", alter_sys=True)
finally:
    if _socket_events:
        sys.stderr.write(f"AUDIT_HOOK_SOCKET_EVENTS={len(_socket_events)}\\n")
        sys.stderr.flush()
        os._exit(99)
"""


class TestVulnScanCLI(unittest.TestCase):
    """Exercise the published CLI contract in isolated temporary directories."""

    def _run_cli(self, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH")
        env["PYTHONPATH"] = (
            f"{_REPO_ROOT}{os.pathsep}{existing_pp}"
            if existing_pp
            else str(_REPO_ROOT)
        )
        proc = subprocess.run(
            [sys.executable, "-c", _AUDIT_RUNNER, *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(
            proc.returncode,
            99,
            f"Audit hook observed socket/network events: {proc.stderr}",
        )
        self.assertNotIn("AUDIT_HOOK_SOCKET_EVENTS=", proc.stderr)
        return proc

    def test_help_succeeds_with_zero_network_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            for argv in (["--help"], ["scan", "--help"], ["diff", "--help"]):
                with self.subTest(argv=argv):
                    proc = self._run_cli(argv, cwd=cwd)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertTrue(proc.stdout.strip())

    def test_refuses_live_target_and_ownership_options_before_io(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            cases = [
                ["scan", "--target", "https://example.com", "--out", "out-1"],
                [
                    "scan",
                    "--target",
                    "https://example.com",
                    "--i-own-this",
                    "example.com",
                    "--out",
                    "out-2",
                ],
                ["scan", "--demo", "--i-own-this", "demo-app", "--out", "out-3"],
                ["scan", "--demo", "--allowlist", "allow.txt", "--out", "out-4"],
                ["scan", "--out", "out-5"],
                ["scan", "--demo", "--variant", "unknown", "--out", "out-6"],
            ]
            for idx, argv in enumerate(cases, start=1):
                with self.subTest(argv=argv):
                    proc = self._run_cli(argv, cwd=cwd)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertFalse((cwd / f"out-{idx}").exists())

    def test_demo_produces_six_records_group_and_four_safe_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            out_dir = cwd / "reports"
            proc = self._run_cli(
                ["scan", "--demo", "--out", str(out_dir), "--json-out", "--quiet"],
                cwd=cwd,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("supersecret123", proc.stdout)

            payload = json.loads(proc.stdout)
            self.assertIsInstance(payload, list)
            self.assertEqual(len(payload), 1)
            report = payload[0]
            self.assertEqual(report["version"], 1)
            self.assertEqual(report["asset"], "demo-app")
            self.assertEqual(len(report["findings"]), 6)
            self.assertGreaterEqual(len(report["groups"]), 1)
            for finding in report["findings"]:
                self.assertEqual(finding["evidence"], "[redacted]")

            asset_dir = out_dir / "demo-app"
            expected_files = (
                "report.json",
                "report.md",
                "report.html",
                "report.sarif",
                "completion.json",
            )
            for name in expected_files:
                self.assertTrue((asset_dir / name).is_file(), f"Missing {name}")

            json_text = (asset_dir / "report.json").read_text(encoding="utf-8")
            md_text = (asset_dir / "report.md").read_text(encoding="utf-8")
            html_text = (asset_dir / "report.html").read_text(encoding="utf-8")
            sarif_text = (asset_dir / "report.sarif").read_text(encoding="utf-8")
            completion_text = (asset_dir / "completion.json").read_text(encoding="utf-8")

            for content in (json_text, md_text, html_text, sarif_text, completion_text):
                self.assertNotIn("supersecret123", content)

            self.assertEqual(json.loads(json_text), report)
            self.assertIn("demo-app", md_text)
            self.assertIn("[redacted]", md_text)

            self.assertIn("<html", html_text.lower())
            self.assertNotIn("<script", html_text.lower())
            self.assertIn("1120px", html_text)
            self.assertIn('id="priorities"', html_text)
            self.assertIn('id="findings"', html_text)
            self.assertIn('class="severity', html_text)

            sarif = json.loads(sarif_text)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("$schema", sarif)
            self.assertEqual(len(sarif["runs"][0]["results"]), 6)

            completion = json.loads(completion_text)
            self.assertIsInstance(completion, dict)
            self.assertTrue(completion)

    def test_diff_reports_one_new_and_one_resolved_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            base_out = cwd / "base-reports"
            changed_out = cwd / "changed-reports"

            res_base = self._run_cli(
                ["scan", "--demo", "--variant", "base", "--out", str(base_out), "--quiet"],
                cwd=cwd,
            )
            self.assertEqual(res_base.returncode, 0, res_base.stderr)

            res_changed = self._run_cli(
                [
                    "scan",
                    "--demo",
                    "--variant",
                    "changed",
                    "--out",
                    str(changed_out),
                    "--quiet",
                ],
                cwd=cwd,
            )
            self.assertEqual(res_changed.returncode, 0, res_changed.stderr)

            res_diff = self._run_cli(
                [
                    "diff",
                    str(base_out / "demo-app" / "report.json"),
                    str(changed_out / "demo-app" / "report.json"),
                ],
                cwd=cwd,
            )
            self.assertEqual(res_diff.returncode, 0, res_diff.stderr)
            diff_data = json.loads(res_diff.stdout)
            self.assertEqual(len(diff_data["new"]), 1)
            self.assertEqual(len(diff_data["resolved"]), 1)
            self.assertEqual(len(diff_data["unchanged"]), 5)
            self.assertNotEqual(diff_data["new"][0], diff_data["resolved"][0])

    def test_batch_config_isolates_assets_and_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            cfg_path = cwd / "jobs.json"
            out_dir = cwd / "batch-reports"
            cfg_path.write_text(
                json.dumps(
                    {
                        "jobs": [
                            {
                                "asset": "alpha-api",
                                "items": [
                                    {
                                        "code": "privacy",
                                        "page": "env",
                                        "evidence": "ALPHA_SECRET=alpha_only_99",
                                    },
                                    {
                                        "code": "retention",
                                        "page": "logs",
                                        "evidence": "ALPHA_RETENTION_RAW",
                                    },
                                ],
                            },
                            {
                                "asset": "beta-web",
                                "items": [
                                    {
                                        "code": "training",
                                        "page": "portal",
                                        "evidence": "BETA_SECRET=beta_only_88",
                                    },
                                ],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )

            proc = self._run_cli(
                [
                    "scan",
                    "--config",
                    str(cfg_path),
                    "--out",
                    str(out_dir),
                    "--json-out",
                    "--quiet",
                ],
                cwd=cwd,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("alpha_only_99", proc.stdout)
            self.assertNotIn("beta_only_88", proc.stdout)

            reports = json.loads(proc.stdout)
            self.assertEqual([r["asset"] for r in reports], ["alpha-api", "beta-web"])

            alpha_report = json.loads(
                (out_dir / "alpha-api" / "report.json").read_text(encoding="utf-8")
            )
            beta_report = json.loads(
                (out_dir / "beta-web" / "report.json").read_text(encoding="utf-8")
            )

            self.assertEqual(alpha_report["asset"], "alpha-api")
            self.assertEqual(len(alpha_report["findings"]), 2)
            self.assertEqual(len(alpha_report["groups"]), 1)

            self.assertEqual(beta_report["asset"], "beta-web")
            self.assertEqual(len(beta_report["findings"]), 1)
            self.assertEqual(beta_report["groups"], [])

            for asset in ("alpha-api", "beta-web"):
                for ext in ("json", "md", "html", "sarif"):
                    text = (out_dir / asset / f"report.{ext}").read_text(encoding="utf-8")
                    self.assertNotIn("alpha_only_99", text)
                    self.assertNotIn("beta_only_88", text)
                self.assertTrue((out_dir / asset / "completion.json").is_file())

    def test_resume_skips_intact_and_regenerates_after_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            out_dir = cwd / "resume-reports"
            asset_dir = out_dir / "demo-app"

            first = self._run_cli(
                ["scan", "--demo", "--out", str(out_dir), "--quiet"],
                cwd=cwd,
            )
            self.assertEqual(first.returncode, 0, first.stderr)
            original_html = (asset_dir / "report.html").read_text(encoding="utf-8")
            original_completion = (asset_dir / "completion.json").read_text(encoding="utf-8")

            # Intact resume succeeds and keeps valid artifacts.
            intact = self._run_cli(
                ["scan", "--demo", "--out", str(out_dir), "--resume", "--quiet"],
                cwd=cwd,
            )
            self.assertEqual(intact.returncode, 0, intact.stderr)
            self.assertEqual(
                (asset_dir / "report.html").read_text(encoding="utf-8"),
                original_html,
            )

            # Corrupt an exported report and verify resume regenerates it.
            (asset_dir / "report.html").write_text("CORRUPTED", encoding="utf-8")
            after_export_corrupt = self._run_cli(
                ["scan", "--demo", "--out", str(out_dir), "--resume", "--quiet"],
                cwd=cwd,
            )
            self.assertEqual(after_export_corrupt.returncode, 0, after_export_corrupt.stderr)
            repaired_html = (asset_dir / "report.html").read_text(encoding="utf-8")
            self.assertNotEqual(repaired_html, "CORRUPTED")
            self.assertIn('id="findings"', repaired_html)

            # Corrupt completion.json and verify resume restores valid completion state.
            (asset_dir / "completion.json").write_text("{corrupt", encoding="utf-8")
            after_state_corrupt = self._run_cli(
                ["scan", "--demo", "--out", str(out_dir), "--resume", "--quiet"],
                cwd=cwd,
            )
            self.assertEqual(after_state_corrupt.returncode, 0, after_state_corrupt.stderr)
            repaired_completion = (asset_dir / "completion.json").read_text(encoding="utf-8")
            self.assertEqual(
                json.loads(repaired_completion),
                json.loads(original_completion),
            )

            # Delete completion.json and verify resume recreates it.
            (asset_dir / "completion.json").unlink()
            after_missing_state = self._run_cli(
                ["scan", "--demo", "--out", str(out_dir), "--resume", "--quiet"],
                cwd=cwd,
            )
            self.assertEqual(after_missing_state.returncode, 0, after_missing_state.stderr)
            self.assertTrue((asset_dir / "completion.json").is_file())

    def test_custom_rules_override_bundled_groups(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            rules_path = cwd / "custom-rules.json"
            out_dir = cwd / "custom-reports"
            rules_path.write_text(
                json.dumps(
                    [
                        {
                            "id": "training-only",
                            "title": "Address overdue training",
                            "requires": ["training"],
                            "fix": "Complete annual operator security training.",
                        }
                    ]
                ),
                encoding="utf-8",
            )

            proc = self._run_cli(
                [
                    "scan",
                    "--demo",
                    "--rules",
                    str(rules_path),
                    "--out",
                    str(out_dir),
                    "--json-out",
                    "--quiet",
                ],
                cwd=cwd,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            reports = json.loads(proc.stdout)
            self.assertEqual([g["id"] for g in reports[0]["groups"]], ["training-only"])


if __name__ == "__main__":
    unittest.main()
