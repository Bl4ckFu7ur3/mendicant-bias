#!/usr/bin/env python3
"""Validate the RPM → OSV ecosystem mapping against real data.

Takes a real `rpm -qa --qf '%{NAME}\t%{EVR}\t%{ARCH}'` dump and asks the official
OSV API for each package using the candidate ecosystem name. For every hit it
pulls the full record and reports which package name and version range OSV
actually uses — that is the question the mapping has to answer, not "does the API
return something".

The tool does not decide applicability; it collects the evidence the agent's own
comparator is then tested against.

Usage:
    validate_rpm_ecosystem.py --inventory FILE [--ecosystem "Rocky Linux:9"] [--limit 20]
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request

API = "https://api.osv.dev"
TIMEOUT = 30


def post(url: str, body: dict) -> dict:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "mendicant-bias-validation/1"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return json.load(response)


def get(url: str) -> dict:
    request = urllib.request.Request(
        url, headers={"User-Agent": "mendicant-bias-validation/1"}
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return json.load(response)


def load_inventory(path: str) -> list[tuple[str, str, str]]:
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) == 3:
                rows.append((parts[0], parts[1], parts[2]))
    return rows


def ranges_for(record: dict, package: str, ecosystem: str) -> list[str]:
    """Flatten the range events OSV publishes for this exact package/ecosystem."""
    events: list[str] = []
    for affected in record.get("affected", []):
        pkg = affected.get("package") or {}
        if pkg.get("name") != package or pkg.get("ecosystem") != ecosystem:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                for key, value in event.items():
                    events.append(f"{key}={value}")
    return events


def exact_affected(record: dict, package: str, ecosystem: str) -> dict | None:
    """The affected entry that actually names our binary package.

    An RLSA lists every binary built from the source package (dbus, dbus-libs,
    dbus-devel, ...). Only the entry whose name matches the installed binary is
    a valid mapping; taking affected[0] would compare against the wrong package.
    """
    for affected in record.get("affected", []):
        pkg = affected.get("package") or {}
        if pkg.get("name") == package and pkg.get("ecosystem") == ecosystem:
            return affected
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--ecosystem", default="Rocky Linux:9")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--json-out")
    args = parser.parse_args()

    inventory = load_inventory(args.inventory)
    # deterministic, and deliberately includes packages with epoch 1
    selected = sorted(inventory, key=lambda row: row[0])[: args.limit]

    rows = []
    for name, evr, arch in selected:
        try:
            response = post(
                f"{API}/v1/query",
                {"package": {"name": name, "ecosystem": args.ecosystem}, "version": evr},
            )
        except urllib.error.HTTPError as error:
            rows.append(
                {
                    "package": name,
                    "evr": evr,
                    "arch": arch,
                    "error": f"HTTP {error.code}",
                    "ids": [],
                }
            )
            continue

        ids = [vuln.get("id") for vuln in response.get("vulns", [])]
        detail = None
        events: list[str] = []
        matched_entry = None
        if ids:
            try:
                detail = get(f"{API}/v1/vulns/{ids[0]}")
                matched_entry = exact_affected(detail, name, args.ecosystem)
                events = ranges_for(detail, name, args.ecosystem)
            except urllib.error.HTTPError as error:
                events = [f"detail fetch failed: HTTP {error.code}"]

        rows.append(
            {
                "package": name,
                "evr": evr,
                "arch": arch,
                "ids": ids,
                # this is the field that matters: does OSV list *our* binary name?
                "exact_name_match": matched_entry is not None,
                "osv_package_name": (matched_entry or {}).get("package", {}).get("name"),
                "osv_purl": (matched_entry or {}).get("package", {}).get("purl"),
                "example_events": events[:4],
            }
        )

    hits = sum(1 for row in rows if row["ids"])
    print(f"ecosystem: {args.ecosystem}")
    print(f"packages checked: {len(rows)}, with advisories: {hits}, without: {len(rows) - hits}\n")
    for row in rows:
        ids = ",".join(row["ids"][:3]) if row["ids"] else "—"
        print(f"{row['package']:22} {row['evr']:26} {row['arch']:7} {ids}")
        if row.get("exact_name_match"):
            print(f"{'':24}events: {row['example_events']}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(rows, handle, indent=2)
        print(f"\nwritten: {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
