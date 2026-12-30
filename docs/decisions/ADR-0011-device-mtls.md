# ADR-0011: Device authentication for the MVP — mutual TLS, not bespoke DPoP

**Status:** Proposed (owner directive 2026-12-30, pending maintainer acceptance)
**Supersedes:** the DPoP preference in `docs/PHASE_3_DEVICE_AUTH_PROFILE.md` for
the MVP. DPoP stays documented as a later alternative.
**Context:** Slice C needs device authentication before any endpoint can accept a
report.

## Context

The brief asked for a comparison before implementing: is DPoP (RFC 9449) or mTLS
the right device authentication for the first backend? The handoff question was
whether a maintained library validates DPoP completely enough to avoid writing
protocol code ourselves.

Finding: no maintained Rust resource-server library in this repository's
dependency set validates DPoP end to end (typ, alg allowlist, public-only JWK,
`htm`, normalised `htu`, `iat`, unique `jti`, `ath`, `cnf.jkt` binding, `nonce`,
replay store). Building that verifier would mean writing security-critical
protocol logic — exactly what the brief forbids as a shortcut.

## Decision

Per-device mutual TLS for the MVP.

1. Each device has its own key pair and client certificate. The private key is
   generated on the endpoint and never leaves it.
2. Enrollment is a one-time, short-lived, tenant-bound invitation (stored only as
   a hash) plus a server challenge that the device signs with the new key. The
   certificate is issued or registered only after that proof.
3. The service maps the **verified certificate fingerprint** to exactly one
   active device and tenant. There is no other source of device identity.
4. Revocation is checked on every new connection; certificates are short-lived.
   A revoked device's existing connections are terminated.
5. Human identities stay separate (OIDC, Authorization Code + PKCE). A device
   certificate never implies a human role.

## Trust boundary: TLS termination

This is the part that decides whether mTLS means anything.

| Deployment | Trusted for identity | Not trusted |
|---|---|---|
| Service terminates TLS itself | the client certificate the TLS stack verified | every header |
| Reverse proxy terminates TLS | the proxy→service channel, which must be authenticated (mTLS or a private network), plus the proxy's own verified value | any client-supplied `X-Forwarded-Client-Cert`, `X-SSL-Client-*`, `Forwarded` |
| Anything else | nothing | everything |

Rules:
1. The service never reads a certificate identity from a header unless the proxy
   connection is authenticated **and** the proxy strips incoming copies of those
   headers before setting its own.
2. The MVP prefers direct TLS termination in the service. Proxied setups are
   supported only with explicit configuration naming the trusted proxy address.
3. `Forwarded`, `X-Forwarded-Host` and `X-Forwarded-Proto` are never used to build
   identity or the externally visible URL.

## Consequences

- No bespoke cryptography and no bespoke protocol verifier in the MVP.
- Certificate lifecycle (CA, issuance, expiry, revocation) becomes part of the
  trusted computing base. A private CA key must never live in the repository or
  the application database; the MVP uses operator-provided material, and CI uses
  a throwaway CA generated per run.
- mTLS is not automatically safer in every deployment: with a sloppy proxy
  configuration it degrades to trusting a header.
- A future mobile/browser client may not be able to present a client certificate;
  DPoP stays documented for that case, to be reconsidered with a maintained
  provider.

## Verification required before this ADR is Accepted

- unknown, expired, revoked, wrong-tenant and mismatched certificates are
  rejected (not just "not authenticated", but "no device identity resolved");
- a revoked device's next connection fails, and an established one is closed;
- spoofed `X-Forwarded-*` / client-cert headers change nothing;
- a certificate mapped to tenant A cannot read or write tenant B data;
- enrollment invitation reuse is rejected;
- RLS tests run as a non-superuser.

None of these are implemented yet; this ADR records the decision, not the proof.
