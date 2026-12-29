# Mendicant Bias — Project Concept

**Document status:** Draft 0.1
**Product category:** Defensive security intelligence and validation network
**Initial target:** Linux endpoints
**Architecture:** Hybrid / local-first / federated contributors
**License:** Apache-2.0

## 1. Executive summary

Mendicant Bias is a community-driven network intended to shorten the distance between a newly published security advisory and a trustworthy defensive response on affected systems.

Today, defenders often have to combine vulnerability feeds, asset inventories, vendor advisories, detection rules, configuration guidance, test environments, and human expertise by hand. Existing tools cover important parts of this workflow. Mendicant Bias proposes a connective layer: local endpoint agents determine what is relevant; shared services normalize and distribute evidence; specialist human and AI-assisted contributors analyse findings; and isolated validation workers test defensive recommendations before they are trusted.

The system is **hybrid**. The endpoint remains the authority for local facts and local actions. Shared services coordinate identities, intelligence records, review, and distribution. Independent organizations and volunteers can contribute knowledge or opt-in compute without receiving unrestricted access to other participants' endpoints.

The core product promise is not “AI automatically fixes everything.” It is: **faster, better-evidenced defensive decisions with verifiable provenance and human control.**

## 2. Problem statement

Security information is abundant but fragmented. A CVE or advisory does not automatically tell an operator whether a specific device is affected, whether the vulnerable component is reachable or enabled, what mitigation is safe in that environment, or whether the proposed mitigation has been independently tested.

The project targets five gaps:

1. **Relevance:** connect a general advisory to the packages and versions installed on a particular endpoint.
2. **Context:** combine vendor advisories, known-exploitation signals, local configuration context, and asset criticality without exporting unnecessary raw telemetry.
3. **Defensive actionability:** turn evidence into clear detection, hardening, upgrade, or configuration guidance.
4. **Validation:** test defensive claims in reproducible, isolated environments before promoting them.
5. **Distribution and trust:** share findings with provenance, signatures, review history, expiry, and revocation—not as anonymous snippets or unverified AI output.

## 3. Vision and value proposition

### Vision

A cooperative security network in which every participant can benefit from shared defensive knowledge while retaining control of their devices, data, and decisions.

### Value by participant

- **Home users and small organizations:** understandable exposure summaries and prioritized, actionable guidance.
- **IT and security teams:** cross-endpoint visibility, evidence trails, and integration with existing controls.
- **Researchers and maintainers:** a structured way to contribute defensive analysis, validation recipes, and corrections.
- **Open-source projects and vendors:** a channel for distributing version-aware mitigations and machine-readable advisories.
- **Compute contributors:** the option to run bounded validation jobs in disposable workers, with clear resource and network limits.

## 4. Product boundaries

### In scope

- Read-only endpoint inventory and vulnerability matching.
- Ingestion of public vulnerability and vendor advisory data.
- Structured defensive findings with references and confidence levels.
- Human-reviewed detection and mitigation recommendations.
- Isolated validation of benign defensive assertions and configuration changes.
- Signed distribution, expiry, revocation, audit history, and local policy enforcement.
- Opt-in sharing and opt-in donated compute.

### Explicitly out of scope

- Scanning or testing systems without documented authorization.
- Exploit development, weaponization, persistence, evasion, credential theft, or payload delivery.
- Arbitrary remote shell access or general-purpose command execution through the network.
- Automatic production remediation in the MVP.
- A custom kernel, kernel driver, or bespoke eBPF enforcement engine in the first releases.
- Replacing established endpoint detection, SIEM, vulnerability management, or threat-intelligence platforms.

## 5. Product model and user experience

The first usable experience is a local Linux CLI with a small local status interface later. A user installs the agent, sees what information will be collected, runs a local inventory, reviews matches, and chooses what—if anything—to share.

The shared service presents findings in a common record format. Each finding shows:

- affected product/package and version range;
- source advisory identifiers and original links;
- local match rationale, if known;
- whether active exploitation is reported by a trusted source;
- impact and confidence, with uncertainty made visible;
- defensive recommendation and alternative mitigations;
- validation status, environment, test version, and limitations;
- reviewer identities/roles, signatures, timestamps, and revocation status.

A recommendation is never represented as a successful fix until a post-change health check confirms the expected state.

## 6. System architecture

### 6.1 Endpoint agent

A small Rust service/CLI installed on Linux. It is local-first and modular.

Initial responsibilities:
- identify distribution, release, kernel, architecture;
- collect installed package inventory through read-only dpkg/RPM metadata adapters (implemented in the first Linux prototype);
- normalize software identifiers where reliable mapping exists;
- match local software with advisory records;
- maintain a local cache and a user-controlled sharing queue;
- verify signatures and policy constraints before importing shared content.

Security constraints:
- no root requirement for baseline inventory;
- no shell interpolation; subprocess calls, where unavoidable, use fixed executable paths and argument arrays;
- no remote task can invoke arbitrary commands;
- explicit allowlist of collected fields;
- local opt-in for each sharing category;
- agent update verification and rollback design before auto-update is enabled.

### 6.2 Coordination and API service

A control plane for account/device enrollment, policy publication, task status, and synchronization. It should not be the only source of truth for endpoint security state. Endpoints remain functional offline and can verify signed packages without the coordination service.

### 6.3 Intelligence ingestion and normalization

Adapters fetch public structured data and vendor advisories, preserve the original source, validate schemas, normalize identifiers, deduplicate records, and track source freshness. Initial candidates:

- OSV for package/version-oriented vulnerability matching;
- CISA Known Exploited Vulnerabilities (KEV) as one prioritization signal;
- vendor security advisories and distribution security trackers;
- CVE/NVD as enrichment, not as the only source of truth.

A data source is never treated as universally complete. Conflicting ranges or advisories remain visible and are resolved through provenance and review, not silently overwritten.

### 6.4 Analysis and orchestration

A bounded workflow may use specialist AI roles for:
- triage and deduplication;
- package/version applicability analysis;
- summarization of vendor guidance;
- drafting detection logic or configuration checks;
- drafting benign validation plans;
- identifying contradictions and missing evidence.

AI outputs are proposals. They must be schema-validated, source-linked, policy-checked, and reviewed. Prompts, attached documents, advisory text, and model outputs are untrusted data. No content may override system policy or directly cause a privileged action.

### 6.5 Validation workers

Short-lived workers run in disposable virtual machines or hardened containers with strict quotas. The initial validation scope is deliberately narrow:

- confirm expected package/configuration state;
- run static or unit tests for defensive rules;
- compare baseline and mitigated configurations;
- check service health and regression conditions;
- run approved synthetic test cases against lab-only fixtures.

Workers receive immutable inputs and return structured results, logs, tool versions, environment descriptors, and hashes. Network egress is disabled by default; any exception must be narrow, justified, and approved. Workers are destroyed after completion. A worker must never receive a participant's production credentials or unrestricted endpoint access.

### 6.6 Community exchange and trust service

The exchange stores signed findings, validation attestations, source links, correction history, and revocation events. Trust is multi-dimensional rather than a single popularity score:

- source reliability;
- completeness of evidence;
- reproducibility;
- reviewer independence;
- recency;
- prior correction and dispute history.

A signature proves who signed a given artifact and that it was not altered; it does not prove that the finding is correct. High-impact recommendations need independent review and reproducible evidence.

### 6.7 Client and administration

The future UI should provide endpoint health, exposure ranking, evidence, data-sharing controls, review queues, approval gates, audit logs, and rollback status. The first release can use CLI and a simple web console; a polished desktop client is not an MVP dependency.

## 7. Data flow

1. **Ingest:** retrieve advisory data from configured sources.
2. **Validate:** check schema, source identity, timestamps, and content size.
3. **Normalize:** map CVE/OSV identifiers, package URLs, ecosystems, version ranges, and source references.
4. **Match locally:** compare endpoint inventory against the normalized advisory cache.
5. **Prioritize:** combine applicability, vendor severity, KEV signal, asset context, and confidence. Do not equate CVSS with local risk.
6. **Analyse:** draft an evidence-backed defensive recommendation.
7. **Validate:** run the approved validation recipe in a disposable lab.
8. **Review:** independent reviewer(s) inspect sources, test evidence, scope, and side effects.
9. **Publish:** create a versioned, signed finding/mitigation bundle with expiry and revocation metadata.
10. **Distribute:** endpoint verifies the signature, source trust, policy, version, and expiry.
11. **Stage:** present the guidance locally, with impact and rollback information.
12. **Approve:** an authorized human chooses whether to apply any change.
13. **Verify:** compare post-change state and health checks; roll back when safe and configured.

## 8. Shared finding format

Every finding should be machine-readable and include at least:

- stable unique identifier and schema version;
- created, updated, valid-until, and revoked-at timestamps;
- source identifiers and immutable source URLs;
- package/product identifiers and affected version ranges;
- observed evidence and environment scope;
- applicability result and confidence rationale;
- severity and prioritization signals, each with source attribution;
- recommendation class: `informational`, `detect`, `harden`, `upgrade`, or `mitigate`;
- validation recipe identifier and validation outcome;
- required approvals and operational risk;
- author, reviewers, signatures, and lineage to previous revisions.

Mitigation instructions must be declarative and typed. The platform should not accept free-form scripts as executable remediation. In later versions, a narrowly defined action catalogue can map approved actions to platform-native package/configuration operations.

## 9. Trust, identity, and governance

- Device enrollment uses short-lived credentials and revocable device identity.
- Contributor identity is separated from device identity.
- Artifacts use content hashes and cryptographic signatures.
- Signing keys are protected; keyless signing and transparency-log tooling may be adopted where the threat model and operational model fit.
- A finding can be independently revalidated and re-signed by another organization.
- Revocation is first-class: compromised keys, stale guidance, or disproven findings can be withdrawn without erasing the audit trail.
- AI-generated work is labelled as AI-assisted and is not allowed to self-approve.
- Contribution rules, security disclosure, moderation, and conflict-of-interest policies are public.

## 10. Privacy and data protection

Default to local processing. The endpoint should share only the minimum fields needed for the selected feature. Avoid uploading usernames, home-directory paths, document names, command histories, process arguments, or full logs by default.

Sharing controls should be granular:
- no sharing;
- anonymized software inventory;
- selected findings only;
- diagnostic bundle after explicit confirmation;
- opt-in compute contribution.

The project should publish a data inventory, retention periods, deletion/export process, and a clear statement about controller/processor roles before operating a hosted service. A paid tier must not weaken privacy settings or grant broader telemetry by default.

## 11. Threat model summary

Primary adversaries include malicious contributors, compromised endpoints, poisoned advisories, malicious or prompt-injected content, compromised signing keys, vulnerable validation workers, and attackers targeting the coordination service.

Core mitigations:
- treat all external data as untrusted;
- strict schemas and bounded parsers;
- no arbitrary remote commands;
- per-tenant authorization and scoped credentials;
- worker isolation, resource limits, and egress denial;
- signed artifacts plus source provenance;
- independent review for high-impact output;
- key rotation, revocation, audit logs, and incident response;
- staged changes, human approval, and tested rollback.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the detailed threat register.

## 12. Technology direction

These are proposals, not irreversible commitments:

| Area | Initial direction | Rationale |
|---|---|---|
| Endpoint agent | Rust | Small deployable binary, strong type discipline, good Linux support |
| Local state | SQLite or files | Offline operation and simple recovery |
| API | HTTPS REST initially | Simpler early interoperability; add streaming only when needed |
| Backend | Rust or Python services | Rust for core/security boundaries; Python for data connectors and research workflows |
| Database | PostgreSQL | Relational integrity, indexing, mature operations |
| Queue | NATS or PostgreSQL queue initially | Avoid premature distributed-systems complexity |
| Finding exchange | JSON schema first; STIX 2.1 mapping where useful | Keep initial format focused while allowing CTI interoperability |
| Signing | Sigstore/Cosign or project-managed signing keys | Verifiable artifact provenance |
| Validation | Disposable VM/container workers | Isolation, reproducibility, bounded execution |
| Runtime telemetry | Optional integration with mature eBPF tooling later | Do not write a custom kernel component |

## 13. Relationship to existing projects

Mendicant Bias should integrate rather than rebuild everything:

- **Wazuh** already provides endpoint agents, inventory, and vulnerability detection across platforms. It is a useful integration and comparison point.
- **OSV** provides structured package/version vulnerability information and an API well suited to software dependency matching.
- **MISP** provides a mature open-source threat-intelligence sharing platform and data feeds.
- **OpenCTI** offers a STIX-oriented intelligence platform and connector ecosystem.
- **Tetragon** provides mature eBPF-based runtime observability/enforcement capabilities; it may be an optional later integration rather than code to duplicate.
- **Sigstore/Cosign** provides artifact signing and verification patterns for signed findings and release bundles.

The proposed differentiator is the end-to-end workflow joining endpoint-specific applicability, evidence lineage, community review, safe defensive validation, and local approval—not a claim to replace these systems.

## 14. Operating model and sustainability

The core agent, schema, API contracts, and reference services should remain open source under Apache-2.0. A hosted service may later offer convenience features such as managed synchronization, organization dashboards, longer audit retention, team policies, and private exchange spaces. Paid features should fund reliable operations and security review, not create privileged access to community endpoints.

Donated compute must be opt-in, capped, transparent, and isolated. Contributors choose accepted job classes, CPU/RAM/disk limits, maintenance windows, and whether outbound network is disabled. A compute worker receives no endpoint credentials and cannot pivot into participant networks.

## 15. Success metrics

Early metrics should emphasize correctness and safety:
- precision of package/version applicability matches;
- percentage of findings with primary-source evidence;
- time from public advisory ingestion to a reviewed defensive finding;
- proportion of high-impact findings independently validated;
- false-positive and correction rates;
- endpoint CPU, memory, disk, and network overhead;
- percentage of data sharing explicitly opted into;
- successful signature verification and revocation propagation;
- rollback success rate in test environments.

Do not optimize for number of alerts, number of AI agents, or raw data volume.

## 16. Key risks and open questions

1. **Name and branding:** the selected name is also associated with a Halo fictional AI. Treat it as a working project name until legal/trademark review is complete, especially before commercial branding.
2. **Scope creep:** avoid building an EDR, SIEM, CTI platform, and autonomous patch manager simultaneously.
3. **False confidence:** signed and AI-generated content can still be wrong; evidence and independent validation remain mandatory.
4. **Data liability:** define source licensing, retention, privacy notices, and hosted-service responsibilities before launch.
5. **Distributed compute abuse:** use a narrowly defined job protocol and strong isolation; never expose a general remote execution service.
6. **Sustainability:** security software requires ongoing maintenance, response operations, and reproducible releases.

## 17. MVP acceptance criteria

The first public MVP is complete only when:

- a Linux user can run the agent without root;
- the agent produces consistently structured, schema-valid, minimal inventory output with an explicit collection timestamp;
- package inventory adapters are read-only and tested against supported distributions;
- advisory ingestion has source attribution and freshness handling;
- package/version matching has automated tests and documented limitations;
- the user can preview exactly what would be shared;
- no endpoint-side network action can execute arbitrary commands;
- findings are versioned and cryptographically verifiable;
- CI builds and tests the project from a clean checkout;
- threat model, privacy notes, and security reporting instructions are published.

The MVP does **not** require autonomous remediation, kernel integration, Windows, Android, LLM orchestration, or a public donated-compute pool.
