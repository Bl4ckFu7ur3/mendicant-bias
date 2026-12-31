#!/usr/bin/env python3
"""Scan the **tracked working tree** for credential patterns.

What this does, exactly:

* it runs `git ls-files`, so it sees the currently tracked files of the checkout -
  **not** the Git history, not untracked runtime files, not artefacts, not logs;
* it matches a finite list of nine credential shapes (see `PATTERNS`);
* it skips a visible allowlist of paths, each with a stated reason, and files whose
  suffix is listed in `SKIP_SUFFIXES`.

What this therefore does **not** prove:

* that no secret exists in an earlier commit (history scanning is a separate,
  optional pre-release task - see `docs/DEPLOYMENT.md`; purging history needs the
  owner's explicit approval);
* that no secret reaches process stdout/stderr at runtime (that is a deployment gate,
  not something a static check can assert);
* that every credential format is covered - only these nine.

`SKIP_SUFFIXES` includes `.lock`: lockfiles are generated, frequently contain hashes
that resemble credentials, and are re-created by the package manager, so a finding
there is noise. The trade-off is stated rather than silent: a credential pasted into a
lockfile would not be reported by this scanner.

Exit code is the point: any finding fails the build. There is no warning mode.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Credential shapes. Each entry: (name, compiled pattern).
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("NUL-separated bearer", re.compile(r"\bBearer [A-Za-z0-9_-]{40,}\b")),
]

# Paths where a pattern match is expected and harmless. Every entry needs a reason.
ALLOWLIST: dict[str, str] = {
    # the scanner's own patterns would match themselves
    "scripts/check_secrets.py": "scanner patterns",
    # CI starts a throwaway PostgreSQL; these are not credentials to anything real
    ".github/workflows/intelligence-api.yml": "throwaway CI database password",
    # tests create a throwaway CA per run, but never store key material
    "tests/setup_probe_role.sql": "throwaway probe role password for a local database",
}

# Files that are never scanned: binary, generated, or vendor content.
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".lock"}
SKIP_DIRS = {".git", "target", "node_modules", "__pycache__"}


def tracked_files() -> list[Path]:
    """Files under version control. A secret in an ignored file is not committed."""
    result = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [ROOT / line for line in result.stdout.splitlines() if line.strip()]


def scan(path: Path) -> list[tuple[str, int, str]]:
    findings: list[tuple[str, int, str]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    for name, pattern in PATTERNS:
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            findings.append((name, line, match.group(0)[:80]))
    return findings



def selftest() -> int:
    """Prove the patterns actually match: a scanner without a positive control is
    decoration. These samples are obviously fake and are never written to disk."""
    samples = {
        "private key block": "-----BEGIN RSA PRIVATE KEY-----",
        "AWS access key id": "AKIAIOSFODNN7EXAMPLE",
        "GitHub token": "ghp_" + "a" * 36,
        "GitHub fine-grained token": "github_pat_" + "a" * 61,
        "Slack token": "xoxb-1234567890-abcdefghij",
        "Stripe live key": "sk_live_" + "a" * 24,
        "Google API key": "AIza" + "a" * 35,
        "JSON web token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIz",
        "NUL-separated bearer": "Bearer " + "a" * 40,
    }
    failures = 0
    for name, sample in samples.items():
        pattern = dict(PATTERNS)[name]
        if not pattern.search(sample):
            print(f"SELFTEST FAILED: {name} does not match its own sample", file=sys.stderr)
            failures += 1

    # and the negative control: ordinary text must not match
    for benign in [
        "the summary mentions a token but no credential",
        "password: probe",
        "-----BEGIN CERTIFICATE-----",
    ]:
        for name, pattern in PATTERNS:
            if pattern.search(benign):
                print(f"SELFTEST FAILED: {name} matches benign text {benign!r}", file=sys.stderr)
                failures += 1

    if failures:
        return 1
    print(f"secret scanner selftest: {len(samples)} patterns match their samples, "
          f"3 benign strings stay clean")
    return 0


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()

    verbose = "--verbose" in sys.argv
    findings: list[tuple[str, str, int]] = []
    scanned = 0

    for path in tracked_files():
        relative = path.relative_to(ROOT).as_posix()
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if relative in ALLOWLIST:
            if verbose:
                print(f"skipped {relative}: {ALLOWLIST[relative]}")
            continue

        scanned += 1
        for name, line, snippet in scan(path):
            findings.append((relative, name, line))
            if verbose:
                print(f"  {relative}:{line} {name}: {snippet}")

    if findings:
        print(f"\n{len(findings)} potential secret(s) found:", file=sys.stderr)
        for relative, name, line in findings:
            print(f"  {relative}:{line}  {name}", file=sys.stderr)
        print(
            "\nIf a match is a false positive, add the path to ALLOWLIST with a reason "
            "rather than weakening the pattern.",
            file=sys.stderr,
        )
        return 1

    print(f"secret scan: {scanned} files checked, no findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
