# ADR-0005: HTTP client and hashing dependencies for Phase 2

- Status: Accepted
- Date: 2026-12-30
- Context: Phase 2 has to talk to osv.dev and the CISA KEV feed over HTTPS and
  verify cached records. The agent so far had only `serde` and `serde_json` as
  dependencies, and a "no network, no shell" property that must not erode
  silently.

## Decision

1. `ureq` (3.x, rustls, no OpenSSL) is used as the HTTPS client. It is blocking,
   small, and needs no async runtime. It is only constructed on the `--online`
   path; the default path builds no client at all.
2. `sha2` (RustCrypto) computes SHA-256 for cache manifests. Hand-rolling the
   hash would be a needless source of correctness bugs.
3. Both are direct dependencies of the agent crate and recorded in `Cargo.lock`.
   The CI advisory job checks every locked crate against OSV on each push.
4. The read-only property is unchanged: the agent writes only to its own cache
   directory (and only when one is configured/available), never to system state.

## Consequences

- The dependency set grows from 4 to roughly 30 crates. That is a real increase
  in supply-chain surface and is accepted because HTTPS without a TLS
  implementation is not possible.
- Vendoring or a pure-std implementation were rejected: re-implementing TLS is
  far riskier than depending on rustls.
- Timeouts are set explicitly (10 s connect, 30 s total, 64 MiB response cap) so
  a slow endpoint cannot hang the agent.
- If the dependency becomes a problem, the transport trait allows replacing the
  client without touching the pipeline: only `http.rs` implements it for
  production.

## References

- https://github.com/algesten/ureq
- https://github.com/RustCrypto/hashes
- docs/PHASE_2_DECISIONS.md, decisions 4 and 6
