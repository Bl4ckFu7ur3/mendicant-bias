# Data handling and privacy — Phase 1

## Current agent behavior

The Phase 1 Linux CLI emits a JSON inventory to standard output. It does not transmit data to a server, create a local database, or write inventory data to disk.

The current collection allowlist is:

- operating-system display name from `/etc/os-release` (`PRETTY_NAME`);
- kernel release from `/proc/sys/kernel/osrelease`;
- operating-system family and CPU architecture as reported by Rust's standard library;
- package name, version, and architecture from `dpkg-query` or `rpm`;
- Unix collection timestamp and package-query status metadata.

The agent does not intentionally collect hostnames, usernames, IP addresses, device identifiers, running processes, browser history, credentials, private files, or network traffic.

## Sharing warning

Package names and versions can reveal installed business applications, security tooling, and aspects of an organization's technology stack. Treat inventory output as sensitive operational information. Review it before attaching it to an issue, sending it to another person, or uploading it to any service.

## Future network features

No telemetry upload or account/device enrollment is implemented. Any future sharing feature must be opt-in, preview the exact fields to be sent, document purpose and retention, support withdrawal, and avoid sending raw host inventory when a narrower derived result is sufficient. This document must be updated before network transmission is introduced.
