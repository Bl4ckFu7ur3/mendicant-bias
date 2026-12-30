# Threat Model — Mendicant Bias

## Security objectives

- Protect endpoint confidentiality and integrity.
- Prevent the network from becoming a remote execution or lateral-movement channel.
- Preserve provenance and integrity of shared findings.
- Contain malicious contributors, poisoned data, and compromised workers.
- Make unsafe or incorrect remediation difficult to publish and impossible to apply silently.

## Assets

- Endpoint inventory and local security posture.
- Device and contributor identities/credentials.
- Advisory records, findings, validation inputs/results, and signatures.
- Signing keys and trust roots.
- Worker infrastructure and its host environment.
- Audit history, user consent, and tenant boundaries.

## Adversaries

- Malicious or compromised community contributor.
- Attacker controlling an endpoint or stealing a device credential.
- Malicious advisory/feed publisher or compromised source account.
- Prompt-injection content embedded in advisories, files, or logs.
- Attacker targeting validation workers or their container runtime.
- Attacker compromising API, storage, CI, or signing infrastructure.
- Insider abusing access or compute contribution.

## Threat register

| Threat | Example impact | Primary controls |
|---|---|---|
| Poisoned advisory | False alert or harmful mitigation | Source provenance, schema validation, cross-source comparison, review, revocation |
| Prompt injection | AI agent misuses tools or leaks context | Treat content as data, finite tool allowlist, no secrets in context, output validation |
| Malicious finding | Endpoint accepts harmful instruction | Typed declarative actions only, signatures, policy checks, review, human approval |
| Compromised contributor key | False content appears authentic | Scoped identity, rotation, revocation, transparency/audit log, independent review |
| Compromised endpoint credential | Unauthorized data access | Short-lived tokens, device scoping, rate limits, revocation, minimal API scopes |
| Worker escape | Access to host or other jobs | Disposable isolation, no secrets, no egress, quotas, hardened runtime, patching |
| Cross-tenant data leak | Exposure of customer inventory | Tenant-scoped authorization, isolation tests, minimization, audit alerts |
| Supply-chain compromise | Malicious release reaches endpoints | Protected CI, pinned dependencies, SBOM, reproducible builds where practical, signed releases |
| Denial of service | Ingestion or worker overload | Rate limits, queue caps, per-tenant quotas, bounded file and job sizes |
| False-positive match | Unnecessary disruptive action | Version-aware matching, confidence/unknown state, no auto-remediation, feedback loop |
| Stale mitigation | Regressions or weakened security | Expiry, source refresh, version scope, health checks, revocation and rollback |
| Privacy overcollection | Unnecessary personal or business data exposed | Local-first, allowlisted fields, opt-in sharing, retention limits, user preview |
| Caller environment tampering | Collector reads a redirected package database or a hostile rpm macro file, so the inventory — and later the vulnerability verdict — is wrong | Collector environment is cleared; only `LC_ALL=C`, `LANG=C` and `PATH` are set; regression test and behaviour-matrix case 12 |

## Non-negotiable safeguards

1. No generic remote shell, arbitrary command, or arbitrary script channel.
2. No production modification in the initial MVP.
3. No testing of third-party targets without explicit authorization.
4. No validation worker receives production credentials or unrestricted endpoint access.
5. No AI output self-approves, self-signs, or bypasses a policy gate.
6. No external record is trusted solely because it is signed or popular.
7. Every published artifact is versioned, attributable, expiring, and revocable.

## Incident handling

A security incident process must support: triage, containment, credential/key revocation, disabling affected connectors or workers, publishing a signed revocation notice, notifying affected operators, preserving forensic audit records, and issuing corrected releases.

## Review triggers

A formal security review is required before: enabling telemetry beyond the allowlist; adding a new remote task type; enabling automatic updates; enabling remediation; allowing network egress from workers; launching donated compute; or shipping a privileged service/driver.
