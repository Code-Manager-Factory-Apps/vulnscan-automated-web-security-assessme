"""Offline command line interface for VulnScan."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .core import normalize, save
from .demo import sample
from .groups import diff as compare_reports
from .groups import prioritize
from .inputs import load
from .reports import render


_FORMATS = ("json", "md", "html", "sarif")
_LIVE_FLAGS = ("--target", "--i-own-this", "--allowlist")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse includes untrusted option values in its default error text.
        raise ValueError("Invalid command line")

    def exit(self, status: int = 0, message: str | None = None) -> None:
        if message:
            self._print_message(message, sys.stderr if status else sys.stdout)
        raise _ParserExit(status)


class _ParserExit(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="vulnscan",
        description=(
            "Offline, assessment-only report pipeline. Live target scanning is "
            "not implemented in this release."
        ),
        epilog=(
            "Live options --target, --i-own-this and --allowlist are unsupported; "
            "they are rejected before any file access."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="validate offline observations and write reports")
    source = scan.add_mutually_exclusive_group(required=True)
    source.add_argument("--demo", action="store_true", help="use the bundled synthetic dataset")
    source.add_argument("--config", metavar="PATH", help="read a JSON observation file")
    scan.add_argument("--variant", choices=("base", "changed"), default="base")
    scan.add_argument("--rules", metavar="PATH", help="trusted public remediation rules JSON")
    scan.add_argument("--out", default="reports", metavar="DIR", help="report directory (default: reports)")
    scan.add_argument("--resume", action="store_true", help="reuse an intact matching asset report")
    scan.add_argument("--quiet", action="store_true", help="suppress progress messages")
    scan.add_argument("--json-out", action="store_true", help="write the report array to stdout as JSON")
    comparison = commands.add_parser("diff", help="compare two previously rendered JSON reports")
    comparison.add_argument("old", metavar="OLD")
    comparison.add_argument("new", metavar="NEW")
    comparison.add_argument("--quiet", action="store_true", help="suppress progress messages")
    comparison.add_argument("--json-out", action="store_true", help="write the diff object to stdout as JSON")
    return parser


def _reject_live_options(argv: Sequence[str]) -> None:
    for token in argv:
        if any(token == flag or token.startswith(flag + "=") for flag in _LIVE_FLAGS):
            raise ValueError("Live target scanning is unsupported; no files were accessed")


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rules_digest(rules: Path | None) -> str:
    path = rules if rules is not None else Path(__file__).with_name("groups.json")
    return _sha256(path.read_bytes())


def _completion_path(directory: Path) -> Path:
    return directory / "completion.json"


def _is_resumable(directory: Path, asset: str, digest: str, rules_digest: str) -> bool:
    state_path = _completion_path(directory)
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if (not isinstance(state, dict) or set(state) != {
                "version", "asset", "digest", "rules_digest", "outputs"}):
            return False
        if (state["version"] != __version__ or state["asset"] != asset
                or state["digest"] != digest or state["rules_digest"] != rules_digest
                or not isinstance(state["outputs"], dict)
                or set(state["outputs"]) != set(_FORMATS)):
            return False
        for extension in _FORMATS:
            path = directory / f"report.{extension}"
            if not path.is_file() or _sha256(path.read_bytes()) != state["outputs"][extension]:
                return False
        return True
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
        return False


def _scan(args: argparse.Namespace) -> int:
    if args.config is not None and args.variant != "base":
        raise ValueError("Variant is available only with --demo")

    raw_jobs = [sample(args.variant)] if args.demo else load(Path(args.config))
    normalized_jobs = [normalize(raw) for raw in raw_jobs]
    reports = [prioritize(report, Path(args.rules) if args.rules else None)
               for report in normalized_jobs]
    rules_digest = _rules_digest(Path(args.rules) if args.rules else None)
    output_root = Path(args.out)
    stdout_reports: list[dict] = []

    for report in reports:
        asset = report["asset"]
        directory = output_root / asset
        digest = _sha256(_canonical(report).encode("utf-8"))
        if args.resume and _is_resumable(directory, asset, digest, rules_digest):
            if not args.quiet and not args.json_out:
                print(f"Reused {asset}: {len(report['findings'])} findings, {len(report.get('groups', []))} groups")
            stdout_reports.append(report)
            continue

        rendered = render(report)
        if set(rendered) != set(_FORMATS) or any(not isinstance(rendered[key], str) for key in _FORMATS):
            raise ValueError("Invalid rendered reports")
        output_hashes = {extension: _sha256(rendered[extension].encode("utf-8"))
                         for extension in _FORMATS}
        # Completion is the commit marker and is always written after every report.
        for extension in _FORMATS:
            save(directory / f"report.{extension}", rendered[extension])
        state = {
            "version": __version__,
            "asset": asset,
            "digest": digest,
            "rules_digest": rules_digest,
            "outputs": output_hashes,
        }
        save(_completion_path(directory), json.dumps(state, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
        if not args.quiet and not args.json_out:
            print(f"Completed {asset}: {len(report['findings'])} findings, {len(report.get('groups', []))} groups")
        stdout_reports.append(report)

    if args.json_out:
        print(json.dumps(stdout_reports, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


def _diff(args: argparse.Namespace) -> int:
    try:
        old = json.loads(Path(args.old).read_text(encoding="utf-8"))
        new = json.loads(Path(args.new).read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("Invalid report JSON") from None
    result = compare_reports(old, new)
    if args.json_out:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    elif not args.quiet:
        print(f"Diff: {len(result['new'])} new, {len(result['resolved'])} resolved, {len(result['unchanged'])} unchanged")
    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        _reject_live_options(arguments)
        args = _parser().parse_args(arguments)
        if args.command == "scan":
            return _scan(args)
        return _diff(args)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except _ParserExit as exc:
        return exc.status
    except OSError:
        print("I/O error", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
