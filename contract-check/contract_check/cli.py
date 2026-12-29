# This file is part of Dependency-Track.
# SPDX-License-Identifier: Apache-2.0
"""Command line: analyse repositories, optionally report only what is new."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

from .rules import ERROR, INFO, RULES, SEVERITY_ORDER, WARNING, Analysis, Finding
from .service import load, load_config

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


class UsageError(Exception):
    pass


def parse_repo(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition("=")
    if not separator:
        name, path = "", value
    root = Path(path).expanduser().resolve()
    if not root.is_dir():
        raise UsageError(f"not a directory: {path}")
    return name or root.name, root


def analyse(repos: list[tuple[str, Path]], config: dict) -> Analysis:
    settings = config.get("services", {})
    services = [load(name, root, settings.get(name, {}).get("prefix"), settings.get(name, {}).get("aliases"))
                for name, root in repos]
    return Analysis(services, set(config.get("external", []))).run()


def git(root: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if result.returncode:
        raise UsageError(f"git {' '.join(args)} failed in {root}: {result.stderr.strip()}")
    return result.stdout.strip()


def checkout_at(root: Path, ref: str, destination: Path) -> Path:
    """The same directory as it was at `ref`, without touching the working tree."""
    if ref.startswith("-"):
        raise UsageError(f"not a git ref: {ref}")
    top = Path(git(root, "rev-parse", "--show-toplevel")).resolve()
    base = git(root, "merge-base", ref, "HEAD")
    prefix = root.relative_to(top).as_posix()
    archive = destination.with_suffix(".tar")
    destination.mkdir(parents=True)
    if prefix != "." and not git(top, "ls-tree", "--name-only", base, "--", prefix):
        return destination  # the directory did not exist yet: everything in it is new
    git(top, "archive", "--format=tar", f"--output={archive}", base, *([] if prefix == "." else [prefix]))
    with tarfile.open(archive) as tar:
        members = [m for m in tar.getmembers() if m.isfile() or m.isdir()]  # links are never followed
        if hasattr(tarfile, "data_filter"):
            tar.extractall(destination, members, filter="data")
        else:
            tar.extractall(destination, members)
    archive.unlink()
    return destination if prefix == "." else destination / prefix


def only_new(findings: list[Finding], known: Counter) -> list[Finding]:
    remaining, out = Counter(known), []
    for finding in findings:
        if remaining[finding.fingerprint] > 0:
            remaining[finding.fingerprint] -= 1
        else:
            out.append(finding)
    return out


def as_text(findings: list[Finding], analysis: Analysis, scope: str) -> str:
    lines = [f"{f.severity.upper():7} {f.rule} {f.service}/{f.file}:{f.line}\n        {f.message}" for f in findings]
    totals = Counter(f.severity for f in findings)
    lines.append(f"\n{scope}: {totals[ERROR]} errors, {totals[WARNING]} warnings, {totals[INFO]} notes")
    c = analysis.coverage
    lines.append(
        f"Read: {c['endpoints']} endpoints, {c['calls']} outbound calls ({c['calls_matched']} matched to a route, "
        f"{c['calls_not_verified'] + c['calls_ambiguous']} not verified), {c['payloads_compared']} payload types compared, "
        f"{c['payloads_not_verified'] + c['bodies_not_verified']} payloads not verified")
    if unmatched := c["calls"] - c["calls_matched"]:
        if c["calls_external"]:
            lines.append(f"{c['calls_external']} outbound calls go to systems declared external")
        lines.append(f"CONTRACT NOT CHECKED for {unmatched} of {c['calls']} outbound calls: they were not matched to a route. "
                     "A result without findings says nothing about them.")
    if c["unreadable_files"]:
        lines.append(f"{c['unreadable_files']} files could not be read")
    if analysis.unconnected:
        lines.append("Not connected (the contract cannot be closed without them):")
        lines += [f"  - {name}, called by {', '.join(sorted(by))}" for name, by in sorted(analysis.unconnected.items())]
    return "\n".join(lines)


def as_json(findings: list[Finding], analysis: Analysis) -> str:
    return json.dumps({
        "findings": [{**f.__dict__, "fingerprint": f.fingerprint} for f in findings],
        "coverage": {**analysis.coverage, "calls_unmatched": analysis.coverage["calls"] - analysis.coverage["calls_matched"]},
        "not_connected": {k: sorted(v) for k, v in analysis.unconnected.items()},
    }, indent=2)


def as_sarif(findings: list[Finding]) -> str:
    level = {ERROR: "error", WARNING: "warning", INFO: "note"}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "contract-check", "rules": [
                {"id": rule, "shortDescription": {"text": text}} for rule, text in RULES.items()]}},
            "results": [{
                "ruleId": f.rule, "level": level[f.severity], "message": {"text": f.message},
                "partialFingerprints": {"contractCheck/v1": f.fingerprint},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f"{f.service}/{f.file}"}, "region": {"startLine": max(f.line, 1)}}}],
            } for f in findings],
        }],
    }, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="contract-check",
        description="Checks the contracts between services and the validations on them. Deterministic: no model, no network.")
    parser.add_argument("repos", nargs="*", metavar="[name=]dir", help="one directory per service")
    parser.add_argument("--config", type=Path, help="JSON with 'services' (aliases, prefix) and 'external' names")
    parser.add_argument("--since", metavar="REF", help="report only what is new since the merge base with this git ref")
    parser.add_argument("--baseline", type=Path, help="report only what is not in this baseline file")
    parser.add_argument("--write-baseline", type=Path, help="accept the current findings into this file and exit")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--output", type=Path, help="write the report here instead of stdout")
    parser.add_argument("--min-severity", choices=[INFO, WARNING, ERROR], default=WARNING, help="lowest severity shown (default: warning)")
    parser.add_argument("--fail-on", choices=[INFO, WARNING, ERROR, "never"], default=ERROR, help="exit 1 from this severity (default: error)")
    parser.add_argument("--rules", action="store_true", help="list the rules and exit")
    return parser


def run(args: argparse.Namespace) -> int:
    if args.rules:
        print("\n".join(f"{rule}  {text}" for rule, text in RULES.items()))
        return EXIT_OK
    if not args.repos:
        raise UsageError("give at least one repository directory")
    repos = [parse_repo(value) for value in args.repos]
    if len({name for name, _ in repos}) != len(repos):
        raise UsageError("two repositories have the same name; use name=dir")
    config = load_config(args.config)
    if not isinstance(config, dict) or not isinstance(config.get("services", {}), dict):
        raise UsageError(f"{args.config}: expected an object with 'services' and 'external'")
    analysis = analyse(repos, config)
    if not analysis.coverage["endpoints"] and not analysis.coverage["calls"]:
        # A run that read nothing must not look like a clean run.
        raise UsageError("no endpoints and no outbound calls were found; check the directories")
    findings = analysis.findings
    if args.write_baseline:
        args.write_baseline.write_text(json.dumps(sorted(f.fingerprint for f in findings), indent=2) + "\n", encoding="utf-8")
        print(f"{len(findings)} findings written to {args.write_baseline}")
        return EXIT_OK
    scope = "Total"
    if args.since:
        with tempfile.TemporaryDirectory() as temporary:
            before = [(name, checkout_at(root, args.since, Path(temporary) / str(i))) for i, (name, root) in enumerate(repos)]
            findings = only_new(findings, Counter(f.fingerprint for f in analyse(before, config).findings))
        scope = f"New since {args.since}"
    if args.baseline:
        known = json.loads(args.baseline.read_text(encoding="utf-8"))
        if not isinstance(known, list):
            raise UsageError(f"{args.baseline}: expected the list written by --write-baseline")
        findings = only_new(findings, Counter(map(str, known)))
        scope = f"{scope}, not in the baseline"
    shown = [f for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.min_severity]]
    report = (as_json(shown, analysis) if args.format == "json"
              else as_sarif(shown) if args.format == "sarif" else as_text(shown, analysis, scope))
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)
    if args.fail_on != "never" and any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on] for f in findings):
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (UsageError, OSError, json.JSONDecodeError) as error:
        print(f"contract-check: {error}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as error:  # a crash must never look like "findings" (exit 1)
        print(f"contract-check: internal error: {type(error).__name__}: {error}", file=sys.stderr)
        return EXIT_USAGE
