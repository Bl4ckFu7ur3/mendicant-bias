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
        # Phase 3 API contracts
        "incident-create": load_json(SCHEMA_DIR / "incidents" / "incident-report.create.schema.json"),
        "incident-accepted": load_json(SCHEMA_DIR / "incidents" / "incident-report.accepted.schema.json"),
        "pagination-page": load_json(SCHEMA_DIR / "common" / "pagination-page.schema.json"),
        "intelligence-public": load_json(SCHEMA_DIR / "intelligence" / "intelligence-record.public.schema.json"),
        "finding": load_json(SCHEMA_DIR / "finding.schema.json"),
        "vuln-report": load_json(SCHEMA_DIR / "vuln-report.schema.json"),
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
        ("vuln-report", FIXTURE_DIR / "vuln-report-basic.json"),
        ("vuln-report", FIXTURE_DIR / "vuln-report-unmapped.json"),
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

    # The report schema must reject an unknown applicability state: a new state
    # may not slip in without a deliberate schema change.
    report = load_json(FIXTURE_DIR / "vuln-report-basic.json")
    report["findings"][0]["applicability"] = "probably_fine"
    if validators["vuln-report"].is_valid(report):
        raise ValueError("vuln report schema unexpectedly accepted an unknown state")
    print("negative schema test: unknown applicability state rejected")

    # An empty API answer must never be representable as not_affected without a
    # reason; the reason field is mandatory, so dropping it must fail.
    report = load_json(FIXTURE_DIR / "vuln-report-basic.json")
    del report["findings"][0]["reason"]
    if validators["vuln-report"].is_valid(report):
        raise ValueError("vuln report schema accepted a finding without a reason")
    print("negative schema test: finding without reason rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
