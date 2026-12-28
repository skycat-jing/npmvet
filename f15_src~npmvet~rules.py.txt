"""Rules for npmvet: checks for package.json and .npmrc."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "script-pipe-to-shell": "high",
    "http-registry": "high",
    "strict-ssl-disabled": "high",
    "npmrc-auth-token": "high",
    "http-dependency": "high",
    "insecure-git-dependency": "high",
    "install-script": "medium",
    "wildcard-dependency": "medium",
    "unpinned-git-dependency": "medium",
    "audit-disabled": "low",
    "file-dependency": "low",
    "prerelease-dependency": "low",
    "lockfile-missing": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

INSTALL_SCRIPTS = {"preinstall", "install", "postinstall"}

DEPENDENCY_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(env\s+)?(sh|bash|zsh|node|python[0-9.]*)\b"
)
COMMAND_SUBST = re.compile(r"\b(sh|bash)\s+-c\s+[\"'].*\$\(")

GIT_SPEC = re.compile(
    r"^(git\+|git://|github:|gitlab:|bitbucket:|gist:)|^[\w.-]+/[\w.-]+(#.*)?$"
)
COMMIT_PIN = re.compile(r"#([0-9a-fA-F]{40})\b")
INSECURE_GIT = re.compile(r"^(git://|git\+http://)")
PRERELEASE = re.compile(r"\d+\.\d+\.\d+-[0-9A-Za-z]|-(alpha|beta|rc|next|canary|dev)[.\d-]*$", re.IGNORECASE)

LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int = 0
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, message: str, subject: str) -> Finding:
    return Finding(rule=rule, severity=RULE_SEVERITY[rule], message=message, subject=subject)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def is_wildcard(spec: str) -> bool:
    text = spec.strip()
    return text in ("*", "x", "X", "latest", ">=*", "", "*.*")


def is_git_spec(spec: str) -> bool:
    text = spec.strip()
    if text.startswith(("npm:", "file:", "link:", "workspace:", "http://", "https://")):
        return False
    return bool(GIT_SPEC.match(text))


def is_commit_pinned(spec: str) -> bool:
    return bool(COMMIT_PIN.search(spec))


def is_prerelease(spec: str) -> bool:
    cleaned = spec.strip().lstrip("^~<>= ")
    if is_git_spec(cleaned) or cleaned.startswith(("http://", "https://", "file:", "link:")):
        return False
    return bool(PRERELEASE.search(cleaned))


def analyse_scripts(scripts: Any) -> List[Finding]:
    findings: List[Finding] = []
    for name, command in _dict(scripts).items():
        if not isinstance(command, str):
            continue
        subject = f"scripts.{name}"
        if name in INSTALL_SCRIPTS:
            findings.append(
                _finding(
                    "install-script",
                    f"scripts.{name} runs automatically on npm install",
                    subject,
                )
            )
        if PIPE_TO_SHELL.search(command) or COMMAND_SUBST.search(command):
            findings.append(
                _finding(
                    "script-pipe-to-shell",
                    f"scripts.{name} pipes a download straight into a shell",
                    subject,
                )
            )
    return findings


def analyse_dependencies(field: str, deps: Any) -> List[Finding]:
    findings: List[Finding] = []
    for name, raw_spec in _dict(deps).items():
        if not isinstance(raw_spec, str):
            continue
        spec = raw_spec.strip()
        subject = f"{field}.{name}"

        if is_wildcard(spec):
            findings.append(
                _finding(
                    "wildcard-dependency",
                    f"{name} is pinned to {spec or 'an empty range'}; installs whatever is latest",
                    subject,
                )
            )
            continue
        if spec.startswith("http://"):
            findings.append(
                _finding(
                    "http-dependency",
                    f"{name} is fetched from a plain http tarball URL: {spec}",
                    subject,
                )
            )
            continue
        if INSECURE_GIT.match(spec):
            findings.append(
                _finding(
                    "insecure-git-dependency",
                    f"{name} is fetched over an unauthenticated or plaintext git URL: {spec}",
                    subject,
                )
            )
            continue
        if is_git_spec(spec):
            if not is_commit_pinned(spec):
                findings.append(
                    _finding(
                        "unpinned-git-dependency",
                        f"{name} tracks a git ref without a commit hash: {spec}",
                        subject,
                    )
                )
            continue
        if spec.startswith(("file:", "link:")):
            findings.append(
                _finding(
                    "file-dependency",
                    f"{name} depends on a local path: {spec}",
                    subject,
                )
            )
            continue
        if is_prerelease(spec):
            findings.append(
                _finding(
                    "prerelease-dependency",
                    f"{name} allows a prerelease version: {spec}",
                    subject,
                )
            )
    return findings


def analyse_package_json(package: Any, has_lockfile: bool = True) -> List[Finding]:
    """Analyse a parsed package.json object."""
    if not isinstance(package, dict):
        return []
    findings: List[Finding] = []
    findings.extend(analyse_scripts(package.get("scripts")))
    for field in DEPENDENCY_FIELDS:
        findings.extend(analyse_dependencies(field, package.get(field)))
    if not has_lockfile:
        findings.append(
            _finding(
                "lockfile-missing",
                "package.json has no lockfile next to it (package-lock.json, yarn.lock, pnpm-lock.yaml)",
                "package.json",
            )
        )
    return findings


def _parse_npmrc(text: str) -> List[tuple]:
    entries = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";", "[")):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        entries.append((key.strip(), value.strip()))
    return entries


def analyse_npmrc(text: str) -> List[Finding]:
    """Analyse the contents of a .npmrc file."""
    findings: List[Finding] = []
    for key, value in _parse_npmrc(text):
        lowered = key.lower()
        subject = key

        if lowered == "registry" or lowered.endswith(":registry"):
            if value.lower().startswith("http://"):
                findings.append(
                    _finding(
                        "http-registry",
                        f"{key} points at a plain http registry: {value}",
                        subject,
                    )
                )
            continue

        if lowered == "strict-ssl" and value.lower() in ("false", "0", "no", "off"):
            findings.append(
                _finding(
                    "strict-ssl-disabled",
                    "strict-ssl is disabled; registry TLS certificates are not verified",
                    subject,
                )
            )
            continue

        if lowered.endswith((":_authtoken", ":_auth", ":_password")) or lowered == "_authtoken":
            if value and "${" not in value:
                findings.append(
                    _finding(
                        "npmrc-auth-token",
                        f"{key} holds a literal credential in a file that is easy to commit",
                        subject,
                    )
                )
            continue

        if lowered == "audit" and value.lower() in ("false", "0", "no", "off"):
            findings.append(
                _finding("audit-disabled", "audit=false disables npm audit on install", subject)
            )

    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    order = {rule: index for index, rule in enumerate(RULE_IDS)}
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), order.get(f.rule, 999), f.source, f.subject),
    )
