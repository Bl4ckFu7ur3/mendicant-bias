# Vorgeschlagene Repository-Struktur

> **Zielbild, nicht Ist-Stand.** Dieses Dokument beschreibt die geplante Monorepo-Struktur.
> Vorhanden sind derzeit ausschließlich `crates/agent/` (der read-only Linux-Agent),
> `schemas/` mit zwei Verträgen, `scripts/`, `tests/` (Fixtures und Verhaltensmatrix)
> und die Dokumentation unter `docs/`. Alle anderen Verzeichnisse sind geplant und
> werden **erst angelegt, wenn eine Implementierungsaufgabe sie tatsächlich füllt** —
> es gibt bewusst keine leeren Crate-, Service- oder Frontend-Platzhalter.

Die Struktur ist als langfristiges Monorepo gedacht. Sie trennt den Open-Source-Client,
Backend-Dienste, Forschung, Validierung, Frontend, Betrieb und optionale kommerzielle Dienste.

```text
mendicant-bias/
├── .github/
│   ├── workflows/                 # CI, Sicherheitsprüfungen, Release-Prüfungen
│   ├── ISSUE_TEMPLATE/            # Bug- und Feature-Vorlagen
│   └── pull_request_template.md
├── crates/                        # Rust Workspace / Open-Source-Kern
│   ├── agent/                      # bestehender Linux-Endpoint-Agent; erhalten
│   ├── agent-core/                 # Agent-Lifecycle, Konfiguration, Zustandsmodell
│   ├── common-types/               # gemeinsame, versionierte Datentypen
│   ├── inventory/                  # OS-, Kernel- und Paket-Inventar
│   ├── detection-engine/            # lokale defensive Ereignis- und Regelauswertung
│   ├── intelligence-client/         # authentifizierter API-Client und Offline-Synchronisierung
│   ├── bundle-verifier/             # Signatur-, Schema- und Versionsprüfung
│   └── platform-linux/              # Linux-spezifische Adapter; weitere Plattformen später
├── services/                       # zentrale Dienste, getrennt deploybar
│   ├── intelligence-api/            # API für freigegebene Intelligence und Client-Synchronisierung
│   ├── ingestion-service/            # Intake und Normalisierung externer Quellen/Meldungen
│   ├── research-orchestrator/        # Aufgabenverteilung für Research-Team und KI-Agenten
│   ├── validation-orchestrator/     # isolierte defensive Validierungsjobs
│   ├── distribution-service/        # signierte Protection Bundles und Rollout-Metadaten
│   ├── identity-service/            # Geräteidentitäten, Rollen, Schlüssel und Autorisierung
│   └── billing-service/             # optionaler Abo-Dienst; strikt vom Schutzkern getrennt
├── workers/
│   ├── research/                    # begrenzte Research-Agenten und Analyse-Pipelines
│   └── validation/                  # kurzlebige, isolierte Test-Worker
├── connectors/
│   ├── osv/                         # OSV-Datenquelle und Import
│   ├── cisa-kev/                    # CISA Known Exploited Vulnerabilities
│   ├── vendor-advisories/           # Herstellerhinweise
│   └── threat-intelligence/         # weitere freigegebene Intelligence-Quellen
├── schemas/                        # versionierte Verträge; source of truth
│   ├── common/
│   ├── vulnerabilities/
│   ├── incidents/
│   ├── findings/
│   ├── detection-rules/
│   ├── protection-bundles/
│   └── validation-results/
├── rules/
│   ├── detection/                  # deklarative lokale Erkennungsregeln
│   └── mitigations/                # deklarative Empfehlungen und Konfigurationshinweise
├── labs/                           # autorisierte, isolierte defensive Testumgebungen
│   ├── harness/                    # Orchestrierung und Ressourcenlimits
│   ├── scenarios/                  # reproduzierbare, sichere Testfälle
│   ├── baselines/                  # bekannte gute Zustände
│   └── safety/                     # Netz-, Daten- und Sandbox-Sicherheitsregeln
├── web/
│   ├── dashboard/                  # Kunden-/Community-Dashboard
│   ├── admin-console/              # Analysten, Kuratoren und Betreiber
│   └── shared-ui/                  # gemeinsame UI-Komponenten
├── desktop/                        # später: Desktop-Shell und lokale Verwaltung
├── android/                        # später: Android-Client mit öffentlichen APIs
├── ops/
│   ├── containers/
│   ├── kubernetes/
│   ├── observability/
│   ├── backups/
│   └── runbooks/
├── tests/
│   ├── integration/
│   ├── contract/
│   ├── end-to-end/
│   ├── security/
│   ├── cross-distro/
│   └── fixtures/
├── docs/
│   ├── architecture/
│   ├── decisions/                  # Architecture Decision Records (ADRs)
│   ├── development/
│   ├── operations/
│   ├── privacy/
│   ├── product/
│   ├── roadmap/
│   └── security/
├── examples/
│   ├── incident-reports/
│   ├── protection-bundles/
│   └── configurations/
├── scripts/                        # lokale Prüf-, Build- und Release-Helfer
├── LICENSE
├── NOTICE
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── CHANGELOG.md
└── Cargo.toml                      # Root-Workspace, wenn mehrere Rust-Crates bereit sind
```

## Verzeichnisverantwortung und Grenzen

### `crates/` — Open-Source-Client und gemeinsam genutzter Rust-Code

Der Endpoint-Agent bleibt unter Apache 2.0 verfügbar. Er verarbeitet lokale Daten, führt lokale
Erkennung aus, verifiziert empfangene Bundles und synchronisiert über dokumentierte APIs. Der Agent
bekommt **keine direkten Datenbank-Zugangsdaten**. Er erhält authentifizierten API-Zugriff und kann
freigegebene Intelligence lokal zwischenspeichern, damit Grundschutz auch offline funktioniert.

Das bestehende `crates/agent/` ist zu erhalten. Module werden nur nach tatsächlicher Extraktion und
Tests in eigene Crates aufgeteilt.

### `services/` — zentrale Netzwerkdienste

Dienste sind nach Vertrauensgrenzen getrennt. Insbesondere sind Meldungsannahme, Analystenfreigabe,
Signierung und Verteilung getrennte Schritte. `billing-service/` darf weder den lokalen Agenten noch
den Zugang zu grundlegenden Sicherheitsupdates sperren.

### `workers/` und `labs/` — Research und Validierung

Research-Agenten sammeln und analysieren öffentliche Hinweise, Herstellerinformationen und
autorisierte Testdaten. Validierungs-Worker sind kurzlebig, ressourcenbegrenzt und standardmäßig
ohne ausgehenden Netzwerkzugriff. Tests dürfen nur in eigenen oder ausdrücklich autorisierten
Laborumgebungen stattfinden. Es werden defensive Eigenschaften und Schutzmaßnahmen validiert;
keine produktiven Systeme oder fremden Ziele werden getestet.

### `schemas/` — gemeinsame Datenverträge

Jedes übertragene Objekt ist versioniert und maschinenvalidierbar. Breaking Changes benötigen eine
neue Schema-Version und einen dokumentierten Migrationspfad.

### `web/` — zwei getrennte Oberflächen

- `dashboard/`: Teilnehmer sehen Geräte, Sicherheitslage, Meldungen, Schutzstatus und Abo.
- `admin-console/`: autorisierte Analysten bearbeiten Research-Fälle, bewerten Meldungen,
  vergleichen Evidenz und geben Inhalte nach unabhängiger Prüfung frei.

Admin-Funktionen dürfen nicht allein durch einen bezahlten Tarif freigeschaltet werden; entscheidend
sind Rollen und explizite Berechtigungen.

## Was nicht in die erste Implementierungswelle gehört

- Keine Windows-/Android-Agenten vor stabiler Linux-Basis.
- Keine autonome Ausführung beliebiger KI-generierter Shell-Befehle.
- Keine Remote-Command-Funktion im Protection Bundle.
- Keine direkte Client-Verbindung zur internen Datenbank.
- Keine automatische Produktionsänderung durch zentrale KI-Agenten.
- Kein Billing-Zwang für grundlegende Erkennungs- und Schutzinformationen.
