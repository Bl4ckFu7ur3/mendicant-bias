# Architecture — Mendicant Bias

## Logical topology

```mermaid
flowchart TD
  subgraph Endpoint[Participant endpoint — Linux first]
    Inv[Read-only inventory]
    Match[Local advisory matcher]
    Policy[Local policy + consent]
    Cache[Signed local cache]
    Inv --> Match --> Policy
    Cache --> Policy
  end

  subgraph Shared[Shared coordination services]
    API[Enrollment + API]
    Intel[Advisory ingestion + normalized intelligence]
    Orchestrator[Bounded analysis workflow]
    Review[Human / independent review]
    Exchange[Signed finding exchange]
    API --> Intel --> Orchestrator --> Review --> Exchange
  end

  subgraph Contributors[Opt-in contributors]
    Humans[Researchers and maintainers]
    Workers[Isolated validation workers]
  end

  Humans --> Orchestrator
  Orchestrator --> Workers --> Review
  Policy <-->|opt-in, minimal data| API
  Exchange -->|signed bundles| Cache
```

## Component responsibilities

### Agent (Rust)
- Read-only inventory adapters.
- Collector subprocesses run with a cleared environment (`LC_ALL=C`, `LANG=C`, `PATH`) so no wrapper can redirect the package database or change locale-dependent output.
- Local cache and schema validation.
- Signature and expiry verification.
- Local matching and policy evaluation.
- Consent UI/CLI and audit log.
- Later: staged remediation adapter behind explicit approval.

### API / coordination service
- Enrollment and short-lived scoped device credentials.
- Tenant isolation, rate limits, synchronization cursor, and audit events.
- No general-purpose remote command endpoint.
- Offline-first semantics: endpoint keeps a local verified cache.

### Intelligence service
- Source connectors, normalization, deduplication, and provenance.
- Original advisory retained as source material; normalized record links back to it.
- Version-aware matching; ambiguous matches remain `unknown` rather than being guessed.

### Analysis workflow
- Task types are finite and schema-defined.
- Model output is a proposal, never a privileged action.
- Retrieved advisory text and files are untrusted and may contain prompt injection.
- Tools are allowlisted per task; secrets are never placed in prompts.

### Validation service
- Disposable worker per task or short task batch.
- Immutable inputs, pinned tool versions, quotas, no ambient credentials.
- Network egress disabled by default.
- Only approved benign defensive tests and owned lab assets.
- Structured result and teardown attestation.

### Trust and publishing service
- Sign findings, schemas, and release artifacts.
- Track authorship, reviewer independence, timestamps, corrections, expiry, and revocation.
- Keep signature verification separate from semantic quality assessment.

## Trust boundaries

1. Endpoint ↔ API: treat remote content as untrusted; authenticate and authorize every request.
2. Source connector ↔ ingestion: protect parser and normalizer from malformed or malicious feeds.
3. LLM ↔ tools: enforce a finite tool allowlist and validate all arguments/results.
4. Orchestrator ↔ worker: worker sees only task-specific inputs; no access to endpoint network.
5. Contributor ↔ community exchange: identity and signatures, moderation, review, and abuse handling.
6. Signing service ↔ endpoint: pin trusted identities/roots and support revocation and key rotation.

## Initial implementation stack

- Rust workspace for agent and shared schema validation.
- JSON Schema for API payload contracts; add STIX 2.1 mappings for interoperability rather than forcing every internal concept into STIX.
- PostgreSQL for canonical records and audit metadata.
- Object storage for large immutable validation artifacts.
- REST/HTTPS first; message broker only once workload requires it.
- Cosign/Sigstore or managed project keys for signatures after key-management design review.

## Platform strategy

- **Linux first:** distro package metadata and read-only inventory; no custom kernel code.
- **Windows later:** documented Windows APIs and ETW; no bespoke driver in early versions.
- **Android later:** normal application sandbox and public APIs; do not imply generic kernel inspection is available to an ordinary app.
- **Kernel/runtime visibility:** consider integrating established eBPF tooling such as Tetragon as an optional component, not building a new kernel sensor as the first milestone.

## Data locality

Raw inventories and logs are local by default. The endpoint can submit a minimal match record or a user-approved diagnostic bundle. Shared findings should describe the vulnerable software and defensive guidance, not expose the originating participant's full host inventory.
