#!/usr/bin/env python3
"""Validate Mendicant Bias schemas and synthetic fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "schemas"
FIXTURE_DIR = ROOT / "tests" / "fixtures"


def load_json(path: Path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    schemas = {
        "host-inventory": load_json(SCHEMA_DIR / "host-inventory.schema.json"),
        "finding": load_json(SCHEMA_DIR / "finding.schema.json"),
    }

    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        print(f"valid schema: {name}")

    validators = {
        name: Draft202012Validator(schema, format_checker=FormatChecker())
        for name, schema in schemas.items()
    }

    fixtures = [
        ("host-inventory", FIXTURE_DIR / "host-inventory-dpkg.json"),
        ("host-inventory", FIXTURE_DIR / "host-inventory-no-packages.json"),
        ("finding", FIXTURE_DIR / "finding-basic.json"),
    ]

    for schema_name, path in fixtures:
        instance = load_json(path)
        errors = sorted(
            validators[schema_name].iter_errors(instance),
            key=lambda error: tuple(str(part) for part in error.absolute_path),
        )
        if errors:
            details = "\n".join(
                f"  {list(error.absolute_path)}: {error.message}" for error in errors
            )
            raise ValueError(f"fixture {path.relative_to(ROOT)} is invalid:\n{details}")
        print(f"valid fixture: {path.relative_to(ROOT)}")

    # A basic negative test ensures that the host schema rejects an unsupported field.
    invalid = load_json(FIXTURE_DIR / "host-inventory-no-packages.json")
    invalid["unexpected_remote_command"] = "must-not-be-accepted"
    if validators["host-inventory"].is_valid(invalid):
        raise ValueError("host inventory schema unexpectedly accepted an unknown field")
    print("negative schema test: unknown host-inventory field rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
