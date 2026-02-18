#!/usr/bin/env python3
"""keyhound - find leaked credentials in a source tree before they ship.

Rules + Shannon-entropy filter, redacted output, JSON/SARIF reports and a
CI-friendly exit code (1 when anything is found).
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import math
import os
import re
import sys
from dataclasses import asdict, dataclass

RULES: list[tuple[str, str, str]] = [
    # (id, description, regex)
    ("aws-access-key", "AWS access key ID", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b"),
    ("aws-secret-key", "AWS secret access key", r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"=:\s]([A-Za-z0-9/+=]{40})\b"),
    ("github-token", "GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("slack-token", "Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    ("slack-webhook", "Slack webhook URL", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    ("stripe-key", "Stripe live key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("openai-key", "OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-[A-Za-z0-9]{48}\b"),
    ("npm-token", "npm access token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("sendgrid-key", "SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("generic-secret", "Hard-coded secret assignment",
     r"(?i)\b(?:password|passwd|secret|api[_-]?key|token|auth)\b\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]"),
]
COMPILED = [(rid, desc, re.compile(rx)) for rid, desc, rx in RULES]
ENTROPY_RULES = {"aws-secret-key": 4.0, "generic-secret": 3.5}

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_BYTES = 2_000_000


@dataclass
class Finding:
    rule: str
    description: str
    path: str
    line: int
    match: str


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def redact(s: str) -> str:
    return s if len(s) <= 8 else f"{s[:4]}{'*' * (len(s) - 8)}{s[-4:]}"


def is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return b"\0" in f.read(4096)
    except OSError:
        return True


def load_ignore(root: str) -> list[str]:
    p = os.path.join(root, ".keyhoundignore")
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]


def scan_file(path: str, rel: str, rules) -> list[Finding]:
    out: list[Finding] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                if "keyhound:allow" in line:
                    continue
                for rid, desc, rx in rules:
                    for m in rx.finditer(line):
                        secret = m.group(1) if m.groups() else m.group(0)
                        if rid in ENTROPY_RULES and entropy(secret) < ENTROPY_RULES[rid]:
                            continue
                        out.append(Finding(rid, desc, rel, n, redact(secret)))
    except OSError as e:
        print(f"[!] {rel}: {e}", file=sys.stderr)
    return out


def scan(root: str, rules, ignore: list[str]) -> list[Finding]:
    if os.path.isfile(root):
        return scan_file(root, os.path.basename(root), rules)
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if any(fnmatch.fnmatch(rel, pat) for pat in ignore):
                continue
            try:
                if os.path.getsize(full) > MAX_BYTES or is_binary(full):
                    continue
            except OSError:
                continue
            findings.extend(scan_file(full, rel, rules))
    return findings


def to_sarif(findings: list[Finding]) -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "keyhound", "rules": [
                {"id": rid, "shortDescription": {"text": desc}} for rid, desc, _ in RULES]}},
            "results": [{
                "ruleId": f.rule, "level": "error",
                "message": {"text": f"{f.description}: {f.match}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path}, "region": {"startLine": f.line}}}],
            } for f in findings],
        }],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan files for leaked credentials.")
    ap.add_argument("path", nargs="?", default=".", help="file or directory (default: .)")
    ap.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("-o", "--output", help="write report to a file instead of stdout")
    ap.add_argument("--rules", help="comma-separated rule ids to enable (default: all)")
    ap.add_argument("-x", "--exclude", action="append", default=[], metavar="GLOB",
                    help="path glob to skip (e.g. 'tests/*'); repeatable, merged with .keyhoundignore")
    ap.add_argument("--list-rules", action="store_true", help="show available rules and exit")
    args = ap.parse_args(argv)

    if args.list_rules:
        for rid, desc, _ in RULES:
            print(f"{rid:<16} {desc}")
        return 0
    rules = COMPILED
    if args.rules:
        wanted = set(args.rules.split(","))
        rules = [r for r in COMPILED if r[0] in wanted]

    root = args.path
    ignore = load_ignore(root if os.path.isdir(root) else ".") + list(args.exclude)
    findings = scan(root, rules, ignore)

    if args.format == "json":
        report = json.dumps([asdict(f) for f in findings], indent=2)
    elif args.format == "sarif":
        report = json.dumps(to_sarif(findings), indent=2)
    else:
        lines = [f"{f.path}:{f.line}  [{f.rule}] {f.description}: {f.match}" for f in findings]
        lines.append(f"\n{len(findings)} finding(s)")
        report = "\n".join(lines)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        print(report)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
