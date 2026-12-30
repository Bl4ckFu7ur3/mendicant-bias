#!/usr/bin/env python3
"""Build a dpkg status database from an official Debian/Ubuntu package index.

The package names, versions and architectures are the real ones published by
the distribution; only the installation state is synthetic, because no package
was actually installed. This lets the agent's dpkg parser run against real
distribution data without touching a host.

Usage:
    build_status.py --packages Packages.xz --output DIR [--installed N]

The output directory can be bind-mounted as /var/lib/dpkg inside a sandbox.
"""

from __future__ import annotations

import argparse
import lzma
import os
import random


def parse_index(path: str) -> tuple[list[tuple[str, str, str, str, str]], int]:
    opener = lzma.open if path.endswith(".xz") else open
    text = opener(path, "rt", encoding="utf-8", errors="replace").read()

    entries: list[tuple[str, str, str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    duplicates = 0

    for block in text.split("\n\n"):
        if not block.strip():
            continue
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if line[:1] in (" ", "\t"):
                continue
            if ":" in line:
                key, value = line.split(":", 1)
                fields[key.strip()] = value.strip()
        if not {"Package", "Version", "Architecture"} <= fields.keys():
            continue
        key = (fields["Package"], fields["Architecture"])
        if key in seen:
            # a real dpkg knows one instance per architecture
            duplicates += 1
            continue
        seen.add(key)
        entries.append(
            (
                fields["Package"],
                fields["Version"],
                fields["Architecture"],
                fields.get("Section", ""),
                fields.get("Maintainer", "Mendicant Bias test <test@example.invalid>"),
            )
        )
    return entries, duplicates


def write_status(entries, output_dir: str, installed: int | None, seed: int) -> int:
    os.makedirs(output_dir, exist_ok=True)
    rng = random.Random(seed)
    count = min(installed if installed is not None else len(entries), len(entries))
    chosen = set(rng.sample(range(len(entries)), count))

    blocks = []
    for index, (name, version, arch, section, maintainer) in enumerate(entries):
        state = "install ok installed" if index in chosen else "deinstall ok config-files"
        blocks.append(
            f"Package: {name}\n"
            f"Status: {state}\n"
            "Priority: optional\n"
            f"Section: {section or 'misc'}\n"
            "Installed-Size: 1\n"
            f"Maintainer: {maintainer}\n"
            f"Architecture: {arch}\n"
            f"Version: {version}\n"
            "Description: synthetic install state over the official package index\n"
        )
    with open(os.path.join(output_dir, "status"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(blocks))
    return count


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--packages", required=True, help="Packages.xz from the distribution")
    parser.add_argument("--output", required=True, help="destination directory")
    parser.add_argument("--installed", type=int, default=None, help="mark only N packages as installed")
    parser.add_argument("--seed", type=int, default=1337)
    args = parser.parse_args()

    entries, duplicates = parse_index(args.packages)
    installed = write_status(entries, args.output, args.installed, args.seed)
    print(
        f"{args.output}: {len(entries)} unique packages ({duplicates} duplicate instances dropped), "
        f"{installed} marked installed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
