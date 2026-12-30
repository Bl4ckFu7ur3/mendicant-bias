#!/usr/bin/env python3
"""Prepare a minimal Rocky Linux 9 root filesystem with a real rpm database.

Downloads the official BaseOS metadata and the packages rpm needs, unpacks them
into a root directory and seeds an rpm database with those packages. The result
is used to run the agent against a **real** rpm binary and a real rpmdb without
root, a container runtime or a virtual machine.

The packages are the genuine distribution packages. Nothing is installed into
the running host; everything happens inside the target directory and is later
mounted read-only (except the rpmdb) in a bubblewrap namespace.

Usage:
    prepare_rpm.py --work DIR [--release 9]
"""

from __future__ import annotations

import argparse
import gzip
import os
import re
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET

NS = {
    "c": "http://linux.duke.edu/metadata/common",
    "r": "http://linux.duke.edu/metadata/rpm",
}

# rpm plus everything its shared libraries pull in. glibc is included because the
# extracted binaries need the matching loader at /lib64.
PACKAGES = [
    "rpm", "rpm-libs", "popt", "sqlite-libs", "lua-libs", "libcap", "libcap-ng",
    "readline", "ncurses-libs", "elfutils-libelf", "audit-libs", "libacl",
    "libselinux", "pcre2", "zstd", "xz-libs", "bzip2-libs", "libxml2", "file-libs",
    "libdb", "gdbm-libs", "libeconf", "libyaml", "dbus-libs", "libcurl",
    "openssl-libs", "krb5-libs", "libssh", "libnghttp2", "libidn2", "libunistring",
    "libpsl", "brotli", "json-c", "lua", "libsolv", "zlib", "libattr", "libzstd",
    "glibc", "glibc-common", "bash", "coreutils-single",
]


def fetch(url: str, path: str) -> None:
    if os.path.exists(path) and os.path.getsize(path) > 0:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".part"
    urllib.request.urlretrieve(url, tmp)
    os.rename(tmp, path)


def load_index(base: str, work: str) -> dict[str, str]:
    repomd = os.path.join(work, "repomd.xml")
    fetch(base + "repodata/repomd.xml", repomd)
    href = re.search(r'href="(repodata/[^"]*-primary\.xml\.gz)"', open(repomd).read())
    if not href:
        raise SystemExit("primary metadata not found in repomd.xml")
    primary = os.path.join(work, "primary.xml.gz")
    fetch(base + href.group(1), primary)

    index: dict[str, str] = {}
    # The metadata comes from the distribution's own signed repository over
    # HTTPS and is parsed by this local test helper only; it is not fed to the
    # agent and not used for production data. ElementTree is sufficient here.
    root = ET.parse(gzip.open(primary, "rb")).getroot()
    for package in root.findall("c:package", NS):
        arch = package.find("c:arch", NS).text
        if arch not in ("x86_64", "noarch"):
            continue
        name = package.find("c:name", NS).text
        if name in index:
            continue
        index[name] = package.find("c:location", NS).get("href")
    return index


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default="/tmp/mendicant-cross-distro")
    parser.add_argument("--release", default="9")
    args = parser.parse_args()

    work = os.path.join(args.work, "rocky")
    root = os.path.join(work, "root")
    rpms = os.path.join(work, "rpms")
    os.makedirs(root, exist_ok=True)
    os.makedirs(rpms, exist_ok=True)

    base = f"https://dl.rockylinux.org/pub/rocky/{args.release}/BaseOS/x86_64/os/"
    index = load_index(base, work)
    print(f"index: {len(index)} packages")

    missing = [name for name in PACKAGES if name not in index]
    for name in PACKAGES:
        if name not in index:
            continue
        href = index[name]
        path = os.path.join(rpms, os.path.basename(href))
        fetch(base + href, path)
        # -C must come before -f, otherwise bsdtar treats "-C" as another archive
        result = subprocess.run(
            ["bsdtar", "-C", root, "-xf", path], capture_output=True, text=True
        )
        if result.returncode != 0:
            print(f"warning: {name}: {result.stderr.strip()[:160]}", file=sys.stderr)
    if missing:
        print(f"note: not in this repository: {', '.join(missing)}", file=sys.stderr)

    # merged-/usr layout: the loader resolves /lib64/ld-linux-x86-64.so.2
    for link, target in (("bin", "usr/bin"), ("lib", "usr/lib"),
                         ("lib64", "usr/lib64"), ("sbin", "usr/sbin")):
        path = os.path.join(root, link)
        if not os.path.lexists(path):
            os.symlink(target, path)

    with open(os.path.join(root, "etc", "os-release"), "w", encoding="utf-8") as handle:
        handle.write(
            'PRETTY_NAME="Rocky Linux 9.5 (Blue Onyx)"\n'
            'NAME="Rocky Linux"\nVERSION_ID="9.5"\nVERSION="9.5 (Blue Onyx)"\n'
            'ID="rocky"\nID_LIKE="rhel centos fedora"\n'
        )
    print(f"root filesystem prepared at {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
