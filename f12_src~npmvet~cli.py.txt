"""Command line entry point for npmvet."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .report import SEVERITY_RANK, render_json, render_text
from .rules import (
    LOCKFILES,
    RULE_IDS,
    RULE_SEVERITY,
    Finding,
    analyse_npmrc,
    analyse_package_json,
    sort_findings,
)

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", ".hg", ".svn"}


def has_lockfile(directory: str) -> bool:
    if any(os.path.isfile(os.path.join(directory, name)) for name in LOCKFILES):
        return True
    parent = os.path.dirname(os.path.abspath(directory))
    if parent != os.path.abspath(directory):
        return any(os.path.isfile(os.path.join(parent, name)) for name in LOCKFILES)
    return False


def collect_targets(targets: List[str]) -> List[tuple]:
    """Return a list of (path, kind) with kind 'package' or 'npmrc'."""
    items: List[tuple] = []
    seen = set()

    def add(path: str, kind: str) -> None:
        key = (os.path.abspath(path), kind)
        if key not in seen:
            seen.add(key)
            items.append((path, kind))

    for target in targets:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(files):
                    if name == "package.json":
                        add(os.path.join(root, name), "package")
                    elif name == ".npmrc":
                        add(os.path.join(root, name), "npmrc")
            continue
        name = os.path.basename(target)
        if name == ".npmrc":
            add(target, "npmrc")
        elif name.endswith(".json"):
            add(target, "package")
        else:
            add(target, "unknown")
    return items


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="npmvet",
        description=(
            "Static review of package.json and .npmrc: install scripts, loose "
            "dependency specs, insecure registries and literal npm tokens."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="package.json, .npmrc or a directory (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    items = collect_targets(args.targets)
    if not items:
        print("npmvet: no package.json or .npmrc files found", file=sys.stderr)
        return 2

    findings: List[Finding] = []
    files_scanned = 0
    packages_scanned = 0
    npmrc_scanned = 0

    for path, kind in items:
        source = os.path.basename(path)
        if kind == "unknown":
            print(f"npmvet: skipping {path}: not a package.json or .npmrc", file=sys.stderr)
            continue
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"npmvet: cannot read {path}: {exc}", file=sys.stderr)
            continue

        if kind == "package":
            try:
                package = json.loads(text)
            except json.JSONDecodeError as exc:
                print(f"npmvet: {path}: {exc}", file=sys.stderr)
                continue
            files_scanned += 1
            packages_scanned += 1
            found = analyse_package_json(package, has_lockfile(os.path.dirname(os.path.abspath(path))))
        else:
            files_scanned += 1
            npmrc_scanned += 1
            found = analyse_npmrc(text)

        for finding in found:
            finding.source = source
            findings.append(finding)

    if files_scanned == 0:
        print("npmvet: no readable configuration found", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, files_scanned, packages_scanned, npmrc_scanned))
    else:
        print(render_text(findings, files_scanned, packages_scanned, npmrc_scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
