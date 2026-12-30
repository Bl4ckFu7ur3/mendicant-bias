# ADR-0010: Rollback and anti-downgrade

**Status:** Accepted (owner directive, 2026-12-30) · **Refines:** rollback
paragraph in `docs/PHASE_3_ARCHITECTURE.md` §D.2

## Decision

Monotonic per-channel sequence numbers plus anti-replay state.

1. Clients store the highest accepted sequence per channel and reject anything
   lower — except inside an explicitly authorised recovery procedure that is
   logged locally.
2. **A rollback is a new, higher-sequence bundle** whose content restores a
   previously known-good rule set. Sequence numbers never move backwards;
   "rollback" describes the content, not the counter.
3. Clients keep the current **and** the previous known-good bundle on disk, so a
   content rollback does not require a download.
4. If a new bundle fails local validation or causes a health regression, the
   client reverts to the previous known-good content, reports the failed
   sequence, and the server pauses the rollout.
5. Revocation beats cache: a revoked key or bundle is rejected even if it is the
   only copy present.

## Consequences

- The server must be able to publish a corrective bundle with a higher sequence
  even when its content is byte-identical to an older one.
- Clients need persistent anti-replay state (highest sequence per channel) that
  survives restarts; losing it must not silently accept an old bundle.
- Offline behaviour is explicit: keep last-known-good rules, show staleness,
  never treat a missing update as evidence of safety.

## Verification

Replay rejected; downgrade rejected; corrective higher-sequence rollback
accepted; revoked bundle rejected despite cache; anti-replay state survives a
restart.
