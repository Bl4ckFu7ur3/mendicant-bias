# ADR-0008: Signing chain and key custody

**Status:** Proposed — key custody and recovery are undecided, therefore no
signing is implemented in the MVP.

## Context

Protection bundles will eventually be distributed to clients. A signature proves
origin and integrity, not correctness. The signing key is the highest-value
secret in the system.

## Decision (shape, not implementation)

1. **Offline root key** authorises and rotates release keys. It never touches the
   API or the database process.

| Level | Key | Lives where | Used for |
|---|---|---|---|
| Root | Ed25519 | offline, air-gapped or HSM | authorising release keys |
| Release | Ed25519, per channel | dedicated signing service, not the API | signing manifests |
| Development | Ed25519, clearly marked | repository fixtures | tests only, never distributed |

2. A signature covers a **canonical manifest**: bundle digest (SHA-256), schema
   version, sequence, channel, target scope, `created_at`, `valid_until`,
   `key_id`. Canonicalisation is JSON Canonicalization Scheme (RFC 8785).
3. Stable or global releases need **two distinct human curator approvals**;
   AI identities cannot approve or sign.
4. Rotation: new release key authorised by the root, old key enters a documented
   overlap window, then is revoked by a signed revocation list with a monotonic
   sequence.
5. Compromise response: revoke the key, publish a new revocation sequence, and
   treat every artifact signed by the revoked key as untrusted — even if cached.

## Consequences

- The MVP implements the manifest *data model and verification rules* only; no
  key material is generated, stored or uploaded.
- Distribution stays disabled until key custody, rotation and recovery have been
  reviewed — an explicit production blocker in the trust contract.

## Verification (when implemented)

Tampered payload, unknown key, revoked key, invalid signature, wrong target,
expired bundle and replayed sequence must all be rejected. One curator alone
must not satisfy the approval rule.
