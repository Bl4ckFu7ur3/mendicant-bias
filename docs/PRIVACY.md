# Data handling and privacy

## Phase 1 agent behavior

The Phase 1 Linux CLI emits a JSON inventory to standard output. It does not transmit data to a server, create a local database, or write inventory data to disk.

The current collection allowlist is:

- operating-system display name from `/etc/os-release` (`PRETTY_NAME`);
- kernel release from `/proc/sys/kernel/osrelease`;
- operating-system family and CPU architecture as reported by Rust's standard library;
- package name, version, and architecture from `dpkg-query` or `rpm`;
- Unix collection timestamp and package-query status metadata.

The agent does not intentionally collect hostnames, usernames, IP addresses, device identifiers, running processes, browser history, credentials, private files, or network traffic.

## Phase 2 advisory check (`vuln-check`)

Default mode is **offline**: nothing is sent anywhere, no socket is opened. Advisories and the KEV catalogue are read from a local cache.

`--online` is a deliberate, per-run opt-in. Only then are the following fields transmitted, and only to `api.osv.dev`:

| field | example | purpose |
|---|---|---|
| package name | `curl` | advisory lookup |
| package version | `7.88.1-10+deb12u5` | version-range matching |
| OSV ecosystem | `Debian:12` | selects the advisory set |

Not transmitted: hostname, username, kernel version, architecture of the host as
such, file paths, user data, or the inventory as a whole. Requests carry a
`User-Agent` string of the form `mendicant-bias-agent/<version>`.

`vuln-check --dry-run` prints exactly this payload and stops before sending.
Package names and versions are never written to the normal log; the human summary
contains counts only.

## Local cache

The cache (default `${XDG_CACHE_HOME:-~/.cache}/mendicant-bias`, overridable with
`--cache-dir`) contains:

- advisory records and the KEV catalogue — public data;
- an index of which advisory ids were returned for which package query.

It does not contain a copy of the inventory. Cache entries are written atomically
and carry a SHA-256 manifest; corrupted entries are treated as absent.
`--max-age-seconds` controls when cached data is flagged `stale`.

## Sharing warning

Package names and versions can reveal installed business applications, security tooling, and aspects of an organization's technology stack. Treat inventory output and vulnerability reports as sensitive operational information. Review them before attaching them to an issue, sending them to another person, or uploading them to any service.

## Future network features

Beyond the opt-in OSV/KEV lookup, no telemetry upload or account/device enrollment
is implemented. Any further sharing feature must be opt-in, preview the exact
fields to be sent, document purpose and retention, support withdrawal, and avoid
sending raw host inventory when a narrower derived result is sufficient. This
document must be updated before such a feature is introduced.
