# Phase 3 — Mendicant Bias Intelligence Network (Architektur)

**Status:** Spezifikation. Kein Produktivcode, keine Datenbank, kein Dienst
implementiert. Grundlage: `docs/MASTER_PLAN.md` Abschnitte 4–9,
`docs/TRUST_BOUNDARIES.md`, ADR-0001…0005.

**Nicht in Phase 3:** Ausführung von Schutzmaßnahmen, automatische
Systemänderungen, Bezahl-Gate vor Sicherheitsinformationen.

---

## A. Intelligence Backend

### A.1 Datenmodell (versioniert, jede Änderung = neue Version)

| Entität | Schlüssel | Pflichtfelder |
|---|---|---|
| `vulnerability` | `osv_id` / `cve_id` | Quellen, Ranges, Ecosystem, `modified`, Vertrauensstufe |
| `finding` | `finding_id` (deterministisch) | Paket, Version, Zustand (`affected`/`not_affected`/`no_known_match`/`unknown`), `stale`, Quellen, `valid_until` |
| `incident_report` | `report_id` (Client-generiert, UUIDv7) | Zeit, Plattform, Regelversion, Schweregrad, begrenzte Evidenz, Einwilligungsstufe |
| `research_case` | `case_id` | Hypothese, Evidenz, Status, zugeordnete Analysten |
| `detection_rule` | `rule_id` + Version | Deklarativ, Zielplattform, Testfälle, Freigabestatus |
| `protection_bundle` | `bundle_id` + Version | Inhalt, Signatur, Ablauf, Widerrufsstatus |

Regeln: Jedes Objekt trägt Provenienz (`source_ids[]`), `schema_version`,
`created_at`, `modified_at`, `trust_level` und — bei Releases — `signature`.

### A.2 API-Skizze

```
GET  /v1/vulnerabilities?ecosystem=&modified_since=&cursor=
GET  /v1/vulnerabilities/{id}
GET  /v1/findings/{finding_id}
POST /v1/incident-reports            (authentifiziert, rate-limited, idempotent)
GET  /v1/bundles?since=&channel=
GET  /v1/bundles/{id}
POST /v1/reports/{report_id}/triage  (nur Analystenrolle)
```

- Sync ist **cursor-basiert** (`modified_since` + `cursor`), nie „alles neu".
- ETag/`If-None-Match` für Bundles; Clients cachen lokal.
- Versionierung in der URL (`/v1`), Breaking Changes nur mit neuer Major-Version
  und dokumentiertem Migrationspfad.
- Kein `DELETE` auf öffentlichen Ressourcen; Widerruf ist ein Zustand, kein Löschen.

### 3. Authentifizierung, Rollen, Berechtigungen

| Rolle | Darf | Darf nicht |
|---|---|---|
| `device` | eigene Findings lesen, Incident melden, Bundles laden | fremde Geräte, Triage, Regeln |
| `analyst` | Reports lesen, Cases bearbeiten, Regeln entwerfen | freigeben, signieren |
| `curator` | freigeben, Bundles erzeugen, widerrufen | Schlüssel erstellen/rotieren |
| `admin` | Rollen, Schlüssel, Audit | Inhalte selbst freigeben (Vier-Augen-Prinzip) |

- Geräteidentität: kurzlebige, scoped Tokens (kein geteiltes Datenbankpasswort,
  siehe MASTER_PLAN §8). Rotation, Widerruf, Rate Limits pro Gerät.
- Jede Änderung erzeugt ein Audit-Event (append-only, nicht löschbar).

### 4. Datenbankarchitektur

- PostgreSQL als Primärspeicher; öffentliche Daten (Advisories) und Rohdaten
  (Incident Reports) in **getrennten Schemata** mit getrennten Rollen.
- Kein Client hat Tabellenzugriff — nur API.
- Objektspeicher (S3-kompatibel) für Bundles und Anhänge, mit Content-Hash im
  Dateinamen.
- Retention: Rohmeldungen 90 Tage (konfigurierbar), abgeleitete Findings länger,
  Audit-Events dauerhaft.
- Volltextsuche über Advisories, nicht über Rohmeldungen.

---

## B. Incident Intake

1. Client erzeugt lokal einen Report nach festem Schema (kein Freitext als
   Pflichtfeld, keine Dateiinhalte, keine Netzwerkströme).
2. **Minimierung vor Versand**: konfigurierbare Kategorien, Allowlist von Feldern,
   Vorschau im Client, Opt-in pro Kategorie.
3. Transport: HTTPS, authentifiziert, idempotent über `report_id`.
4. Intake prüft: Schema, Größe, Rate, Signatur der Geräteidentität, Dubletten.
5. **Deduplizierung**: Hash über normalisierte Kernfelder; ähnliche Reports werden
   gruppiert, nicht zusammengeführt.
6. **Priorisierung**: Schweregrad × Reichweite × Neuheit × Quellenvertrauen.
7. **Missbrauchserkennung**: Rate-Anomalien, identische Reports von vielen Geräten
   (Sybil), Replay (Nonce + Zeitfenster), auffällige Evidenzverteilung.
8. **Fallverwaltung**: Report → Triage → Case → (optional) Research → Ergebnis.
9. Rohdaten dürfen **nie** direkt eine globale Regel ändern (MASTER_PLAN §5).

Datenschutz-Leitplanke: Ein Report ohne ausreichende Einwilligung wird abgelehnt,
nicht „teilweise" gespeichert.

---

## C. Research Team (Rollen als Prozess, nicht als Autonomie)

| Rolle | Eingabe | Ausgabe | Grenze |
|---|---|---|---|
| Intelligence Collector | Quellen (OSV, KEV, Hersteller) | normalisierte Advisories mit Provenienz | nur öffentliche/autorisierte Quellen |
| Vulnerability Researcher | Advisory, Produktdaten | technische Analyse, Reproduktionsbedingungen | Reproduktion nur in eigenen Laboren |
| Attack Pattern Analyst | Reports, Advisories | Hypothesen über Muster | keine Attribution ohne Beleg |
| Defense Engineer | Analyse | deklarative Erkennungsregeln, Mitigations | keine ausführbaren Skripte |
| Validation Agent | Regel, Testfälle | Testergebnis, Grenzen | isolierte, kurzlebige Worker; kein Egress |
| Intelligence Curator | alle Ergebnisse | Freigabe oder Ablehnung | Vier-Augen-Prinzip, keine Eigenfreigabe |

Regeln: Jede Stufe hat ein Schema für Ein- und Ausgabe. KI-Agenten dürfen
analysieren und entwerfen, aber **nicht** freigeben, signieren oder Schlüssel
halten. Widersprüche zwischen Quellen werden dokumentiert, nicht gemittelt.

---

## D. Protection Distribution

### D.1 Bundle-Inhalt (deklarativ)

```json
{
  "bundle_id": "mb-2027-0001",
  "schema_version": "1.0.0",
  "created_at": "2027-01-15T10:00:00Z",
  "valid_until": "2027-04-15T10:00:00Z",
  "min_agent_version": "0.3.0",
  "targets": { "platform": "linux", "distros": ["Rocky Linux:9"] },
  "rules": [ { "rule_id": "det-0007", "version": 3, "type": "declarative", "body": { } } ],
  "mitigations": [ { "id": "mit-0002", "action": "package_update_recommendation", "requires_operator_approval": true } ],
  "validation": { "tested_against": ["pos-1", "neg-1"], "result": "pass" },
  "revocation": { "url": "https://…/revocations", "sequence": 42 }
}
```

Keine ausführbaren Programme, keine Shell-Befehle, keine Fernsteuerung.

### D.2 Signatur und Vertrauen

- Signatur über den kanonischen JSON-Inhalt (JCS), Algorithmus Ed25519.
- Getrennte Schlüssel für Entwicklung, Staging, Produktion; Produktionsschlüssel
  offline (HSM oder Air-Gapped), Rotation jährlich, Widerruf über signierte Liste.
- Client prüft: Signatur, Schema, `min_agent_version`, `valid_until`,
  Zielplattform, **lokale Policy** (was darf automatisch aktiviert werden).
- Signatur beweist Herkunft und Integrität, **nicht** inhaltliche Richtigkeit.
- Widerruf: signierte Liste mit Sequenznummer; Client lehnt ältere Sequenzen ab.
- Rollback: Client behält die vorherige Bundlegeneration, bis die neue validiert ist.

### D.3 Verteilung

- Pull, nicht Push: Client fragt (`since`, `channel`), Server antwortet mit
  Delta oder 304.
- Staged rollout: Kanäle `canary` → `stable`, mit Anteil und Abbruchkriterium.
- Kein Client ist auf Erreichbarkeit angewiesen: lokale Regeln gelten weiter.

---

## E. Frontend

| Fläche | Inhalt | Rolle |
|---|---|---|
| Teilnehmer-Dashboard | Gerätestatus, Findings, Bundle-Stand, Datenschutzeinstellungen | `device`-Owner |
| Schwachstellenansicht | je Paket: Zustand, Begründung, Fix-Version, KEV-Status, Datenalter | Teilnehmer |
| Incident-Übersicht | eigene Meldungen, Status, Rückmeldung | Teilnehmer |
| Research-Status | welche Fälle offen sind, ohne interne Details | Teilnehmer (reduziert) |
| Admin-Konsole | Triage, Cases, Freigaben, Bundles, Audit, Rollen | `analyst`/`curator`/`admin` |

Grundsätze: Zustände (`affected`, `unknown`, `no_known_match`) müssen visuell
unterscheidbar sein — ein leerer Treffer darf nie grün aussehen. Jede Ansicht
zeigt Datenalter und Quellen. Admin-Funktionen hängen an Rollen, nicht am Tarif.

---

## F. Geschäftsmodell (Leitplanken)

- **Community (kostenlos, dauerhaft):** Open-Source-Client, lokaler Abgleich,
  freigegebene öffentliche Schutzinformationen, grundlegende Bundles.
- **Plus:** gehostete Synchronisierung, Historie, persönliche Berichte.
- **Team:** gemeinsame Ansichten, Rollen, Audit-Aufbewahrung.
- **Enterprise:** private Instanzen, Support, Integrationen.

Harte Regel: **Der lokale Schutz funktioniert ohne Subscription.** Ein
Zahlungsproblem darf weder den Agenten noch den Zugang zu grundlegenden
Sicherheitsinformationen abschalten; `billing-service` ist technisch vom
Schutzkern getrennt (eigene Datenbank, eigener Deploy, kein gemeinsamer
Ausfallbereich).

---

## Abhängigkeiten und Reihenfolge

1. **Identität zuerst** (Geräte, Rollen, Tokens) — ohne sie kein Intake.
2. **Advisory-Sync** (read-only) — liefert sofort Nutzen, geringes Risiko.
3. **Incident Intake** — erst wenn Minimierung und Missbrauchserkennung stehen.
4. **Research-Prozess** — braucht Cases, Evidenz, Vier-Augen.
5. **Bundle-Verteilung** — erst nach Schlüsselkonzept und Audit der Signaturkette.
6. **Frontend** — beginnt mit dem Teilnehmer-Dashboard, Admin-Konsole parallel
   zur Triage.

## Offene Entscheidungen (vor Implementierung zu klären)

1. Betriebsmodell des Backends: einzelne Organisation oder Multi-Tenant von Tag 1?
2. Wie lange werden Rohmeldungen aufbewahrt, und wer darf sie entschlüsseln?
3. Signaturkette: eigene PKI oder Sigstore/Cosign mit Transparency Log?
4. Wer darf Kanäle (`canary`/`stable`) zuweisen — Curator oder Admin?
5. Wie wird ein Bundle zurückgerollt, wenn ein Client es schon aktiviert hat?

## Was diese Phase ausdrücklich nicht ist

Kein autonomes Angriffswerkzeug, kein Remote-Command-Kanal, kein Ersatz für
menschliche Freigabe, kein Versprechen vollständiger Erkennung. Die
Sicherheitsaussagen bleiben so vorsichtig wie in Phase 2: `unknown` ist ein
gültiges, häufiges Ergebnis.
