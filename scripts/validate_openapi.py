#!/usr/bin/env python3
"""Validate the OpenAPI contract against the 3.1 specification.

YAML syntax checks are not enough: an OpenAPI document can parse as YAML and
still be invalid (for example `bearerFormat` on a non-bearer security scheme).
This uses a real validator and fails the build on any structural error.

Usage: python3 scripts/validate_openapi.py [path ...]
"""

from __future__ import annotations

import sys
from pathlib import Path

try:
    from jsonschema.exceptions import ValidationError
    from openapi_spec_validator import validate
    from openapi_spec_validator.readers import read_from_filename
except ImportError as error:  # pragma: no cover - dependency hint
    print(f"missing dependency: {error}", file=sys.stderr)
    print("install with: pip install openapi-spec-validator", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str]) -> int:
    targets = [Path(arg) for arg in argv[1:]] or list((ROOT / "docs" / "api").glob("*.yaml"))
    if not targets:
        print("no OpenAPI documents found", file=sys.stderr)
        return 2

    failures = 0
    for path in targets:
        try:
            spec, _ = read_from_filename(str(path))
            # relative $refs (schemas/…, api/…) only resolve with a base URI;
            # without it every external reference looks missing
            validate(spec, base_uri=path.resolve().as_uri())
        except ValidationError as error:
            failures += 1
            print(f"INVALID {path.relative_to(ROOT)}: {error.message}", file=sys.stderr)
            instance = getattr(error, "instance", None)
            if isinstance(instance, dict) and "type" in instance:
                print(f"  offending scheme: {instance.get('type')}", file=sys.stderr)
        except Exception as error:  # noqa: BLE001 - report any validator failure
            failures += 1
            print(f"INVALID {path.relative_to(ROOT)}: {error}", file=sys.stderr)
        else:
            version = spec.get("openapi", "?")
            print(f"valid OpenAPI {version}: {path.relative_to(ROOT)}")

    if failures:
        print(f"\n{failures} document(s) failed validation", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
