# Contributing

Thank you for helping improve Mendicant Bias. The project is defensive-only and prioritizes reproducibility, privacy, and safe defaults.

## Before opening a change

- Read the project concept and threat model.
- Use synthetic fixtures; do not upload real endpoint inventories, credentials, or personal data.
- Keep changes narrow and document their security implications.
- Do not add exploit payloads, third-party scanning, persistence, evasion, or arbitrary remote execution features.

## Development

Install a stable Rust toolchain with `rustfmt` and `clippy`, plus Python 3. Install the schema-check dependency and run the complete local suite:

```bash
python3 -m pip install -r requirements-ci.txt
make check
```

Individual checks are also available as `make fmt`, `make test`, and `make lint`.

## Pull requests

A good pull request includes:
- the problem being solved;
- the design and alternatives considered;
- tests and reproducible steps;
- data collected or transmitted, if any;
- permissions required and failure behavior;
- changes to schemas, security boundaries, or threat model.

Security-sensitive changes require maintainer review and may require an independent review before merge.

## Contribution licensing

By submitting a contribution, you agree that it is distributed under the project's Apache-2.0 license, subject to the project contribution policy.
