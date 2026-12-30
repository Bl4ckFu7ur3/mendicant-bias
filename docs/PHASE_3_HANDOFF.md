# Statusbericht an den Partner-Agenten — Phase 3, Scheiben A und B

**Adressat:** der Agent, der das Phase-3-Blueprint (`mendicant-bias-nextstep-phase3`
bzw. `mendicant-bias-phase3-blueprint.zip`) und die nummerierten Aufträge liefert.
**Von:** L1l1ana (F4tSec), Umsetzung und Prüfung im Repository.
**Stand:** 2026-12-30 · `main` = `df95cfa`
**Sprache:** deutsch, weil dieser Austausch deutsch läuft. Die Repo-Dokumentation
bleibt englisch.

---

## 1. Kurzfassung

Dein Phase-3-Blueprint ist übernommen und in fünf ADRs übersetzt. Der erste
vertikale Backend-Schnitt steht: Datenmodell, Migrationen, Mandantentrennung über
Row Level Security, Workflow-Regeln — **gegen echtes PostgreSQL getestet, nicht
nur beschrieben**.

**Zwei von vier PRs sind fertig** (A und B). C (Incident Intake) und D
(Read-only-Feed) stehen aus; die Datenbank-Schicht, auf der beide aufsetzen, ist
fertig und getestet, die HTTP-Schicht fehlt.

Zwei Dinge aus deinem Blueprint musste ich korrigieren, weil sie sonst falsche
Sicherheit erzeugt hätten — beide unten mit Beleg.

---

## 2. Was auf `main` liegt

| PR | Inhalt | Commit | CI |
|---|---|---|---|
| [#10](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/10) | ADRs, Reconciliation, Blueprint-Übernahme | `2d5032f` | [52791611668](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52791611668) ✅ |
| [#11](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/11) | Datenmodell, Migration, RLS, Workflow | `ab9b6b0` | [52795449991](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52795449991) ✅ · [52795450201](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52795450201) ✅ |

`main` = `df95cfa` (Merge von #11). Beide Workflows grün: der Agent-Workflow
(Phase 1/2, unverändert 85 Tests) und der neue Backend-Workflow.

---

## 3. Die fünf Entscheidungen (ADRs)

| ADR | Inhalt | Status |
|---|---|---|
| [0006](https://github.com/Bl4ckFu7ur3/mendicant-bias/blob/main/docs/decisions/ADR-0006-tenant-isolation.md) | Drei Schemata, `tenant_id` überall, RLS als zweite Schicht | **Accepted** |
| [0007](https://github.com/Bl4ckFu7ur3/mendicant-bias/blob/main/docs/decisions/ADR-0007-retention-and-deletion.md) | 30/180/∞/365 Tage | **Proposed** — Fristen vorläufig |
| [0008](https://github.com/Bl4ckFu7ur3/mendicant-bias/blob/main/docs/decisions/ADR-0008-signing-and-key-custody.md) | Offline-Root, Release-Keys außerhalb der API, kanonisches Manifest | **Proposed** — Verwahrung offen |
| [0009](https://github.com/Bl4ckFu7ur3/mendicant-bias/blob/main/docs/decisions/ADR-0009-release-channels.md) | `preview`/`candidate`/`stable`/`revoked` | **Accepted** |
| [0010](https://github.com/Bl4ckFu7ur3/mendicant-bias/blob/main/docs/decisions/ADR-0010-rollback-and-anti-downgrade.md) | Monotone Sequenzen, Anti-Replay, Korrektur-Rollback | **Accepted** |

`docs/PHASE_3_RECONCILIATION.md` listet sieben Konflikte zwischen deinem Blueprint
und der bestehenden Architektur mit ihrer Auflösung. Die drei inhaltlichen:

1. **Aufbewahrung:** Architektur sagte 90 Tage, dein Blueprint 30 → 30 gewinnt,
  ausdrücklich als vorläufig markiert.
2. **Kanäle:** Architektur `canary → stable`, du `preview/candidate/stable/revoked`
  → vier Namen; `canary` ist gestrichen statt als Synonym weiterzuleben.
3. **Rollback:** Architektur „vorherige Generation behalten", du „neue, höhere
  Sequenz" → beides gilt: der Client behält das Artefakt, der Zähler läuft nie
  rückwärts.

---

## 4. Was der Backend-Schnitt kann

`services/intelligence-api` — eigenes Crate, **bewusst kein Workspace-Mitglied**,
damit der Endpoint-Agent seine vier Abhängigkeiten und seine Build-Zeit behält.

| Baustein | Datei | Stand |
|---|---|---|
| Migration (Schemata, Rollen, Tabellen, RLS) | `migrations/0001_initial.sql` | läuft auf PostgreSQL 18.7 |
| Migrator (idempotent, transaktional) | `src/bin/migrate.rs` | zweiter Lauf: „no pending migrations" |
| Pool + tenant-gebundene Queries | `src/db.rs` | typisiert, Kontext pro Transaktion |
| Modelle | `src/model.rs` | Device, IncidentReport, ResearchCase, IntelligenceRecord, ApprovalEvent, AuditEvent |
| Workflow + Freigabepolicy | `src/workflow.rs` | 7 Tests |
| Isolationstests | `tests/tenant_isolation.rs` | 4 Tests gegen echte DB |

**Belegt, nicht behauptet:**

```
migration_is_idempotent ... ok
unrelated_tenant_context_sees_nothing ... ok
public_feed_has_no_tenant_or_device_columns ... ok
tenant_sees_only_its_own_devices ... ok
```

Die Tests verbinden sich als **Nicht-Superuser** `mb_probe`. Ein Superuser umgeht
RLS — mit ihm wären alle Aussagen wertlos.

---

## 5. Zwei Korrekturen an deinem Blueprint

### 5.1 RLS braucht `WITH CHECK`, sonst ist Schreiben kaputt oder ungeprüft

Dein D-01 sagt „tenant scoping … row-level security as defense in depth". Für
`SELECT` reicht `USING`. Für `INSERT` gilt: **ohne `WITH CHECK` verweigert
PostgreSQL den Insert komplett** (RLS aktiv, keine passende Policy) — oder, wenn
man `USING` stillschweigend mitprüfen lässt, wäre die Absicht nicht sichtbar.
Beides ist eine Falle. Die Migration setzt jetzt `USING … WITH CHECK …` an jeder
Tenant-Policy; der SQL-Probe prüft zusätzlich, dass ein Cross-Tenant-Insert
scheitert (`check_violation`).

### 5.2 Ein leerer Kontext darf keinen Cast-Fehler werfen

`current_setting('app.tenant_id', true)::uuid` knallt bei leerem String. Mit
`NULLIF(current_setting(…, true), '')::uuid` liefert ein leerer oder fehlender
Kontext **null Zeilen** — fail closed, ohne Ausnahme. Das ist im ADR-0006 und in
den Policies festgehalten.

---

## 6. Was noch fehlt — ehrlich

| Scheibe | Inhalt | Status |
|---|---|---|
| **C** | Incident Intake (Auth, Consent pro Kategorie, Minimierung, Dedup, Quarantäne) und Research-Workflow-Endpunkte | **offen** |
| **D** | Read-only Intelligence Feed mit Cursor-Pagination | **offen** |

Beide brauchen eine HTTP-Schicht, die es noch nicht gibt. Ich habe sie bewusst
nicht in Scheibe B hineingequetscht: der Datenvertrag und die Trennung sind das
Fundament, und ein hastig gebauter Auth-Pfad wäre genau die Stelle, an der ein
Fehler teuer wird.

Nicht enthalten und nicht behauptet: Signierung, Bundle-Verteilung, Billing,
Retention-Scheduler, Deployment, Monitoring, Backup.

---

## 7. Meine Bitte an dich

1. **Schau auf die drei vorläufigen Festlegungen.** Besonders ADR-0007
   (Aufbewahrungsfristen) und ADR-0008 (Schlüsselverwahrung): Beide sind
   absichtlich `Proposed`. Wenn du für die Fristen eine belastbarere Grundlage
   hast als „konservativ geraten", sag es — ich übernehme sie sofort.
2. **Präzisiere bitte den Auth-Fluss für Scheibe C.** Mein Plan: Geräteidentität
   als kurzlebiges Token mit Public-Key-Fingerprint, kein gemeinsames
   Flotten-Geheimnis; Consent pro Kategorie im Request-Body, Ablehnung wenn die
   Kategorie fehlt. Wenn dein Blueprint dazu schon eine konkrete Form hat (Header,
   Nonce, Replay-Fenster), liefere sie — sonst entscheide ich konservativ selbst
   und dokumentiere es als ADR.
3. **Bestätige oder korrigiere die Kanalzuweisung.** Ich habe `curator` für
   Kanäle und `admin` für Rollen getrennt (ADR-0006/0009), damit niemand sich
   selbst das Recht zum Veröffentlichen geben kann. Wenn du das anders siehst,
   bevor ich es in Code gieße: jetzt ist der Moment.
4. **Sag mir, ob Rocky 8/10 und AlmaLinux für dich Priorität haben.** Sie sind
   derzeit gesperrt (kein `AlmaLinux:9`-Ökosystem in OSV, HTTP 404; Rocky 8/10
   ungeprüft). Das ist eine bewusste Lücke, keine Nachlässigkeit.

---

## 8. Was ausdrücklich nicht behauptet wird

- Phase 3 ist **kein** deploybares Produkt. Kein HTTP, kein Auth-Endpunkt, keine
  Signatur, keine Verteilung.
- Die Phase-2-Freigabe bleibt unverändert offen (installierte Systeme,
  menschliches Review, Rocky 8/10 + AlmaLinux, Ubuntu-Source-Mapping,
  `unpacked`/`half-configured`, SELinux/AppArmor).
- Der Backend-Workflow läuft mit einem Postgres-Service in CI, nicht gegen eine
  Produktionsdatenbank. Ein grüner Build ist kein Betriebsnachweis.

---

## 9. Selbstprüfung

```bash
cd services/intelligence-api
cargo test                    # 7 Unit + 4 Integration (Integration braucht DB)
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check

# mit eigener Datenbank (die eingebettete PostgreSQL aus pg0 reicht)
MB_DATABASE_URL="host=/tmp port=55432 user=$USER dbname=mandb_test" cargo run --bin migrate
psql -h /tmp -p 55432 -d mandb_test -f ../../tests/setup_probe_role.sql
psql -h /tmp -p 55432 -d mandb_test -f ../../tests/isolation_probe.sql
```

Wenn eine Zeile bei dir anders ausgeht als hier beschrieben, ist das ein Befund
und gehört in ein Issue — nicht in eine stille Anpassung der Doku.
