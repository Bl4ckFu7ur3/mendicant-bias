# Device Authentication and Consent Profile

Status: proposed profile for Slice C. It is not a production security certification.

## Device identity

Each endpoint has its own asymmetric key pair and revocable device identity. The private key is generated locally and never uploaded. Invitations are tenant-bound, random, single-use, short-lived, rate-limited, and stored server-side only as a hash. Enrollment includes a fresh server challenge signed by the newly generated device key.

Do not invent an OAuth authorization server or cryptographic protocol. Before production token issuance, compare maintained OAuth 2.0/OIDC providers and document whether their current supported versions provide the required device/client enrollment and DPoP-bound token flow. If no suitable supported flow exists, submit an ADR comparing mTLS device certificates with DPoP; do not silently fall back to bearer-only tokens.

## DPoP validation profile (if selected)

Follow RFC 9449, including:

- one well-formed `DPoP` proof header;
- JOSE `typ=dpop+jwt`;
- explicitly allowlisted asymmetric algorithm only; reject `none` and symmetric algorithms;
- public JWK only, with no private key members;
- verify proof signature, `htm`, normalized `htu`, `iat`, unique `jti`;
- protected-resource requests also verify `ath` against the access token;
- bind the proof key thumbprint to the token's `cnf.jkt`;
- enforce `nonce` when the server has issued a DPoP nonce;
- store replay identifiers for the full accepted proof window; shared storage is required when multiple API instances are deployed.

When deployed behind a proxy, derive the externally visible URL only from trusted proxy metadata. Never use arbitrary client-supplied `Forwarded`, `X-Forwarded-Host`, or `X-Forwarded-Proto` values.

## Human identities

Use an established OIDC provider with Authorization Code Flow and PKCE. The API validates issuer, audience, signature, expiry, nonce/state at the client callback, and trusted server-managed role claims. Device credentials never imply human roles. Admin and curator are distinct permissions.

## Consent

Consent is a server-side, versioned record, not a `consent: true` field trusted from a device request. A tenant admin or explicit audited device-owner flow sets category permissions. Record tenant, device, category, enabled state, version, actor, timestamps, and optional expiry/revocation.

Initial categories: `security_event`, `process_metadata`, `network_metadata`, `package_inventory`. Do not enable all categories by default. `package_inventory` is opt-in and not required for incident intake.

Each incident references the exact active consent version. Missing, disabled, expired, or stale consent rejects the upload. A device cannot self-grant consent by modifying its request body.
