# ADR-0009: Protection release channels

**Status:** Accepted (owner directive, 2026-12-30) · **Supersedes:** `canary` →
`stable` from `docs/PHASE_3_ARCHITECTURE.md` §D.3

## Decision

Four names, with distinct meanings:

| Channel | Audience | Requirements |
|---|---|---|
| `preview` | developers, test systems (opt-in) | schema-valid, signed with a development or preview key |
| `candidate` | validation cohort (opt-in) | test evidence attached, one curator approval |
| `stable` | default client channel | validation passed, **two** human curator approvals, complete manifest |
| `revoked` | nobody | lifecycle state that blocks an artifact; not subscribable |

Rules:

1. A client never moves to a *less* conservative channel silently. The change is
   a local administrator action and is visible in the client configuration.
2. No channel bypasses signature verification, expiry, target checks or local
   policy.
3. `revoked` takes precedence over cached availability: a revoked artifact cannot
   be re-enabled by replaying an old manifest.
4. Smallest cohort first for `stable`: rollout by cohort with stop conditions.

## Consequences

- `canary` disappears from the documentation as a channel name; existing text
  was updated rather than kept as a synonym, to avoid two vocabularies.
- Channel assignment is a curator action; role management stays with admin
  (ADR-0006 role split), so no one can grant themselves publishing rights.

## Verification

Client-side tests: channel downgrade refused without local action; `revoked`
wins over cache; unknown channel rejected.
