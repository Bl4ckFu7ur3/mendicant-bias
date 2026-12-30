#!/usr/bin/env python3
"""Check every locked crate against the OSV vulnerability database.

Reads Cargo.lock, asks https://api.osv.dev/v1/querybatch for each package and
fails when a known advisory affects the locked version. OSV aggregates RustSec
advisories, so this is the same data `cargo audit` reports, without compiling a
toolchain extension in CI.

Exit codes: 0 = no known vulnerabilities, 1 = findings present, 2 = the query
itself failed (network or API problem), so a broken check can never look green.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "Cargo.lock"
API = "https://api.osv.dev/v1/querybatch"
ECOSYSTEM = "crates.io"
TIMEOUT_SECONDS = 30


def locked_packages() -> list[tuple[str, str]]:
    text = LOCK.read_text(encoding="utf-8")
    blocks = text.split("[[package]]")[1:]
    packages: list[tuple[str, str]] = []
    for block in blocks:
        name = re.search(r'^name = "([^"]+)"', block, re.MULTILINE)
        version = re.search(r'^version = "([^"]+)"', block, re.MULTILINE)
        source = re.search(r'^source = "registry', block, re.MULTILINE)
        if not (name and version and source):
            continue  # workspace members carry no registry source
        packages.append((name.group(1), version.group(1)))
    return packages


def query(packages: list[tuple[str, str]]) -> list[list[str]]:
    body = {
        "queries": [
            {"package": {"name": name, "ecosystem": ECOSYSTEM}, "version": version}
            for name, version in packages
        ]
    }
    request = urllib.request.Request(
        API,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        payload = json.load(response)
    results = payload.get("results", [])
    if len(results) != len(packages):
        raise RuntimeError(
            f"OSV returned {len(results)} results for {len(packages)} packages"
        )
    return [[vuln.get("id", "?") for vuln in entry.get("vulns", [])] for entry in results]


def main() -> int:
    if not LOCK.is_file():
        print(f"error: {LOCK} not found", file=sys.stderr)
        return 2

    packages = locked_packages()
    if not packages:
        print("error: no registry packages found in Cargo.lock", file=sys.stderr)
        return 2

    try:
        findings = query(packages)
    except (urllib.error.URLError, TimeoutError, RuntimeError, json.JSONDecodeError) as error:
        print(f"error: OSV query failed: {error}", file=sys.stderr)
        return 2

    affected = [
        (name, version, ids)
        for (name, version), ids in zip(packages, findings, strict=True)
        if ids
    ]
    print(f"checked {len(packages)} locked crates against OSV")
    if affected:
        for name, version, ids in affected:
            print(f"  {name} {version}: {', '.join(ids)}", file=sys.stderr)
        print(f"{len(affected)} crate(s) with known advisories", file=sys.stderr)
        return 1
    print("no known vulnerabilities in the locked dependency set")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
