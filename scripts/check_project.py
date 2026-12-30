#!/usr/bin/env python3
"""Configuration and documentation checks for the Mendicant Bias repository.

Verifies, without network access:

* every internal Markdown link points at a file that exists;
* every workflow and GitHub configuration file parses as YAML;
* every TOML manifest parses;
* every JSON schema and fixture parses;
* every shell script parses with ``bash -n`` (when bash is available).

Exit code 0 means every check passed. Any finding is printed and exits 1, so CI
fails loudly instead of shipping a broken link or an unparsable workflow.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "target", "node_modules", ".venv-ci"}

failures: list[str] = []
checked = {"links": 0, "yaml": 0, "toml": 0, "json": 0, "shell": 0}


def walk(pattern: str):
    for path in ROOT.rglob(pattern):
        if not any(part in SKIP_DIRS for part in path.parts):
            yield path


def check_links() -> None:
    link_pattern = re.compile(r"\]\(([^)\s]+)\)")
    for path in walk("*.md"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in link_pattern.finditer(text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:", "#", "<")):
                continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            checked["links"] += 1
            resolved = (path.parent / target).resolve()
            if not resolved.exists():
                failures.append(
                    f"{path.relative_to(ROOT)}: broken link -> {target}"
                )


def check_yaml() -> None:
    try:
        import yaml  # noqa: PLC0415 - optional dependency, reported when missing
    except ModuleNotFoundError:
        failures.append(
            "PyYAML is not installed; install requirements-ci.txt to check YAML"
        )
        return

    targets = list(walk("*.yml")) + list(walk("*.yaml"))
    for path in targets:
        checked["yaml"] += 1
        try:
            yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as error:  # noqa: BLE001 - report any parse error
            failures.append(f"{path.relative_to(ROOT)}: invalid YAML: {error}")


def check_toml() -> None:
    for path in walk("*.toml"):
        checked["toml"] += 1
        try:
            tomllib.loads(path.read_text(encoding="utf-8"))
        except Exception as error:  # noqa: BLE001
            failures.append(f"{path.relative_to(ROOT)}: invalid TOML: {error}")


def check_json() -> None:
    for path in walk("*.json"):
        checked["json"] += 1
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except Exception as error:  # noqa: BLE001
            failures.append(f"{path.relative_to(ROOT)}: invalid JSON: {error}")


def check_shell() -> None:
    bash = shutil.which("bash")
    if bash is None:
        print("note: bash not available, skipping shell syntax check")
        return
    for path in walk("*.sh"):
        checked["shell"] += 1
        result = subprocess.run(
            [bash, "-n", str(path)], capture_output=True, text=True, check=False
        )
        if result.returncode != 0:
            failures.append(
                f"{path.relative_to(ROOT)}: shell syntax error: {result.stderr.strip()}"
            )


def main() -> int:
    check_links()
    check_yaml()
    check_toml()
    check_json()
    check_shell()

    print(
        "checked: "
        f"{checked['links']} links, {checked['yaml']} YAML, {checked['toml']} TOML, "
        f"{checked['json']} JSON, {checked['shell']} shell scripts"
    )
    if failures:
        print(f"\n{len(failures)} finding(s):", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("configuration and documentation checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
