# Phase 3 reconciliation: existing architecture vs. blueprint

**Date:** 2026-12-30 · **Blueprint:** `mendicant-bias-phase3-blueprint.zip`
(SHA256 `6fa34e87…e60be0`, verified) · **Baseline:** `main` = `5de9be5`

The blueprint supplements `docs/PHASE_3_ARCHITECTURE.md`. This document records
where the two agree, where they conflict, and how each conflict was resolved.
Nothing here is a deployment authorization: Phase 2 stays unapproved for
production use, and Phase 3 stays design-plus-MVP until the owner signs off.

## Adopted unchanged

- Trust domains and data-flow invariants (`PHASE_3_TRUST_CONTRACT.md`).
- The vertical-slice sequence: contracts → auth → intake → review → public feed.
- Non-goals: no live incident collection, no bundle signing, no billing.
- "Raw incident reports never reach the public feed" — already demanded by
  `PHASE_3_ARCHITECTURE.md` §B.9; the trust contract states it as an invariant.

## Conflicts and their resolution

| # | Topic | Existing architecture | Blueprint | Resolution |
|---|---|---|---|---|
| 1 | Raw incident retention | 90 days (configurable) | 30 days | **30 days**, marked provisional (ADR-0007). The shorter window wins because raw evidence is the most sensitive class and the MVP collects no long-term analytics from it. |
| 2 | Release channels | `canary` → `stable` | `preview` / `candidate` / `stable` / `revoked` | **Four channel names** adopted (ADR-0009). `canary` becomes `candidate`; `preview` is added; `revoked` is an explicit lifecycle state, not a channel to subscribe to. |
| 3 | Rollback semantics | "client keeps the previous bundle generation until the new one is validated" | rollback is a *new, higher* sequence; sequences never decrease | **Higher-sequence rollback** adopted (ADR-0010). The two are compatible: the client keeps the previous *artifact* locally, while the *sequence* stays monotonic. |
| 4 | Tenancy | open question: single organisation or multi-tenant from day one | shared PostgreSQL with `tenant_id` + RLS | **Multi-tenant from day one** (ADR-0006), because retrofitting tenancy onto audit and case tables is expensive and error-prone. |
| 5 | Signing scope | Ed25519 over canonical JSON, separate keys, revocation list | offline root key, release keys outside the API process, manifest with digest/sequence/channel/expiry/key-id | **No conflict**, blueprint is more precise. Adopted as ADR-0008, status Proposed: key custody is still undecided. |
| 6 | Service layout | `services/intelligence-api` in `PROJECT_STRUCTURE.md` | same, plus "intake may start as a module inside the API" | **One service, intake as a module.** Splitting into two services before there is a measured reason would be infrastructure theatre. |
| 7 | Channel authority | open question: curator or admin assigns channels | not specified explicitly | **Curator** assigns channels, **admin** manages roles and keys. Separated so one person cannot both approve content and grant themselves the right to publish it. |

## Deliberately not implemented from the blueprint

- Retention purges run as deterministic SQL, but no scheduler ships in the MVP.
- No OpenAPI file is generated yet; endpoints are documented in
  `docs/PHASE_3_API.md` so the contract exists before the code grows.
- No staging/production split, no monitoring, no backup story — those are
  production blockers listed in the trust contract and stay open.

## Status of the blueprint documents

| Blueprint file | Disposition |
|---|---|
| `PHASE_3_DECISIONS_DRAFT.md` | superseded by ADR-0006 … ADR-0010; kept as reference |
| `PHASE_3_MVP_EXECUTION_PLAN.md` | adopted into `docs/PHASE_3_MVP_PLAN.md` |
| `PHASE_3_TRUST_CONTRACT.md` | adopted into `docs/PHASE_3_TRUST_CONTRACT.md` |

## Phase 2 remains untouched

This work does not change the Phase 2 release stages. The open Phase 2 items —
installed-system tests, human review, Rocky 8/10 and AlmaLinux, Ubuntu
binary-to-source, `unpacked`/`half-configured` states, SELinux/AppArmor — remain
open exactly as recorded in `docs/PHASE_2_RELEASE_GATES.md`.
