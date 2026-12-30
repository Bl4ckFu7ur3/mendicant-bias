# Dokumentation

Diese Datei listet die verbindlichen Dokumente und ihren Status. Reine Zielbilder sind als
solche gekennzeichnet und dürfen nicht als umgesetzter Funktionsstand gelesen werden.

## Produkt und Architektur

| Dokument | Inhalt | Status |
|---|---|---|
| [MASTER_PLAN.md](MASTER_PLAN.md) | Produktvision, Rollen, Datenbereiche, Roadmap Phase 1–10, Nicht-Ziele, Definition of Done | verbindliche Vision; Implementierungsstand separat prüfen |
| [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) | Zielbild der Monorepo-Struktur mit Verzeichnisverantwortung | **Zielbild**, nur teilweise umgesetzt |
| [TRUST_BOUNDARIES.md](TRUST_BOUNDARIES.md) | Vertrauensgrenzen zwischen Agent, Diensten und Forschung | Zielbild |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Komponenten des aktuellen Agents | umgesetzt (Phase 1) |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Bedrohungsregister, Schutzmaßnahmen | umgesetzt (Phase 1) |
| [PRIVACY.md](PRIVACY.md) | Datenerhebung und -minimierung des aktuellen Agents | umgesetzt (Phase 1) |

## Entscheidungen

| Dokument | Inhalt | Status |
|---|---|---|
| [decisions/ADR-0001-phase-2-data-sources.md](decisions/ADR-0001-phase-2-data-sources.md) | OSV als Primärquelle, KEV als Priorisierungssignal, keine Inventarübertragung per Default | Proposed |
| [decisions/ADR-0002-open-client-and-subscriptions.md](decisions/ADR-0002-open-client-and-subscriptions.md) | Client bleibt Open Source, Abos betreffen nur verwaltete Dienste | Accepted (Zielbild) |
| [decisions/ADR-0003-signed-protection-bundles.md](decisions/ADR-0003-signed-protection-bundles.md) | Signierte Bundles erst nach Review-/Key-Design | Proposed |
| [decisions/ADR-0004-incident-data-minimization.md](decisions/ADR-0004-incident-data-minimization.md) | Datenminimierung bei Vorfallmeldungen | Proposed |
| [decisions/ADR-0005-http-and-hashing-dependencies.md](decisions/ADR-0005-http-and-hashing-dependencies.md) | HTTPS-Client (ureq/rustls) und SHA-256 für Phase 2 | Accepted |
| [decisions/ADR-0006-tenant-isolation.md](decisions/ADR-0006-tenant-isolation.md) | Multi-Tenancy, Schemata, RLS | Accepted |
| [decisions/ADR-0007-retention-and-deletion.md](decisions/ADR-0007-retention-and-deletion.md) | Aufbewahrungsfristen, Löschung | **Proposed** (Fristen vorläufig) |
| [decisions/ADR-0008-signing-and-key-custody.md](decisions/ADR-0008-signing-and-key-custody.md) | Signaturkette, Schlüsselverwahrung | **Proposed** |
| [decisions/ADR-0009-release-channels.md](decisions/ADR-0009-release-channels.md) | Kanäle preview/candidate/stable/revoked | Accepted |
| [decisions/ADR-0010-rollback-and-anti-downgrade.md](decisions/ADR-0010-rollback-and-anti-downgrade.md) | Rollback, Sequenzen, Anti-Replay | Accepted |
| [DECISIONS.md](DECISIONS.md) | Frühe Architekturentscheidungen des Agents | umgesetzt |

## Phase 1 — Linux-Agent

| Dokument | Inhalt |
|---|---|
| [PHASE_1_VALIDATION.md](PHASE_1_VALIDATION.md) | Prüfmatrix, Befunde, Regressionstests, offene Punkte |
| [CROSS_DISTRO_RESULTS.md](CROSS_DISTRO_RESULTS.md) | Echte Debian-/Ubuntu-/Rocky-Binaries, 22 Prüfungen, Grenzen |
| [AUDIT_HANDOFF.md](AUDIT_HANDOFF.md) | Audit-Bericht an den Partner-Agenten (Phase 2): Diskrepanzen, Fallen, offene Punkte |
| [PHASE_3_HANDOFF.md](PHASE_3_HANDOFF.md) | Statusbericht an den Partner-Agenten: ADRs, Backend-Schnitt, Bitte um Rückmeldung |
| [PHASE_2_RELEASE_GATES.md](PHASE_2_RELEASE_GATES.md) | Vier Freigabestufen, Kriterien und ihr Status |
| [RPM_ECOSYSTEM_VALIDATION.md](RPM_ECOSYSTEM_VALIDATION.md) | Rocky-9-Paketmatrix gegen OSV, Epoch-Befund, Entscheidung |
| [UBUNTU_SOURCE_MAPPING.md](UBUNTU_SOURCE_MAPPING.md) | Binary-to-Source-Bewertung, gemessene Grenzen |
| [INSTALLED_DISTRO_VALIDATION.md](INSTALLED_DISTRO_VALIDATION.md) | Warum keine echten installierten Systeme getestet wurden |
| [REVIEW_REPORT.md](REVIEW_REPORT.md) | Unabhängiges Agenten-Review: 12 Befunde, Behandlung, Grenzen |
| [RELEASE_STATUS.md](RELEASE_STATUS.md) | Entwicklungsstand, was fehlt |
| [PUBLICATION_CHECKLIST.md](PUBLICATION_CHECKLIST.md) | Veröffentlichungs-Checkliste |
| [UPLOAD_GUIDE.md](UPLOAD_GUIDE.md) | Wie das Repository geprüft und veröffentlicht wird |
| [ROADMAP.md](ROADMAP.md) | Phasenübersicht mit Status |

## Phase 2 — OSV/KEV-Abgleich

| Dokument | Inhalt | Status |
|---|---|---|
| [PHASE_2_SPEC.md](PHASE_2_SPEC.md) | Spezifikation, Testplan T-01…T-16, OSV-Vertrag, Stale-Regeln, aufgelöste offene Fragen | verbindlich |
| [PHASE_2_DECISIONS.md](PHASE_2_DECISIONS.md) | Entscheidungsprotokoll zu Quellen, Mapping, Cache, Zuständen, Datenschutz, Signierung | verbindlich |
| [PHASE_2_EXECUTION_PLAN.md](PHASE_2_EXECUTION_PLAN.md) | Schrittfolge und Abnahmekriterien der Implementierung | verbindlich |

## Phase 3 — Intelligence Network

| Dokument | Inhalt | Status |
|---|---|---|
| [PHASE_3_ARCHITECTURE.md](PHASE_3_ARCHITECTURE.md) | Backend, Incident Intake, Research-Rollen, Signaturverteilung, Frontend, Geschäftsmodell | Spezifikation, kein Code |
| [PHASE_3_RECONCILIATION.md](PHASE_3_RECONCILIATION.md) | Abgleich Architektur ↔ Blueprint, sieben Konflikte aufgelöst | verbindlich |
| [PHASE_3_MVP_PLAN.md](PHASE_3_MVP_PLAN.md) | Umsetzungsplan der ersten Scheibe | übernommen |
| [PHASE_3_TRUST_CONTRACT.md](PHASE_3_TRUST_CONTRACT.md) | Vertrauensdomänen und Invarianten | übernommen, bindend für den MVP |
| [PHASE_3_DECISIONS_DRAFT.md](PHASE_3_DECISIONS_DRAFT.md) | Ursprünglicher Entscheidungsentwurf | nur Referenz, ersetzt durch ADR-0006…0010 |
| [PHASE_2_IMPLEMENTATION.md](PHASE_2_IMPLEMENTATION.md) | Was implementiert ist, Teststatus T-01…T-16, Grenzen | umgesetzt, nicht freigegeben |

## Grenze

Wo Zielbild und Code auseinanderfallen, gilt der Code. Kein Dokument in diesem Ordner
behauptet Funktionalität, die nicht durch Tests und CI gedeckt ist.
