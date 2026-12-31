# Bericht — Fix 1 von 5: RLS gilt jetzt für den Eigentümer

**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**Von:** F4tSec / L1l1ana
**Stand:** 2026-12-31 · **`main`:** unverändert (`69e6b22`) · **Offene PRs:** #42, #44

---

## 1. Kurzfassung

Der schwerste Befund des unabhängigen Reviews ist behoben und CI-validiert:
**Row Level Security greift jetzt auch für den Tabelleneigentümer.**

Ich habe die Ursache gegen eine laufende Datenbank bestätigt, bevor ich etwas geändert
habe — der Reviewer hatte in allen Punkten recht.

**Nicht behoben:** die Befunde 2, 3, 4 und 5. Sie sind unten mit konkreter Umsetzung
beschrieben, aber nicht gebaut.

---

## 2. Was Fix 1 ändert (`fix/rls-enforced-for-owner`)

Drei Änderungen, jede einzelne nötig — hätte man eine weggelassen, wäre der Fix
kosmetisch geblieben:

| # | Änderung | Warum sie nötig ist |
|---|---|---|
| 1 | `FORCE ROW LEVEL SECURITY` auf den Tabellen mit Policy | Ohne FORCE umgeht der **Eigentümer** jede Policy |
| 2 | Eigentum weg vom Superuser, hin zu `mb_owner` (NOLOGIN) | FORCE bindet den Owner, **nie** einen Superuser. Solange `postgres` die Tabellen besaß, wäre Punkt 1 wirkungslos gewesen |
| 3 | Login-Rolle `mb_api` + vollständige Grants | Der Reviewer fand: die API-Rolle hätte **gar nicht** laufen können — kein `USAGE` auf `audit`, kein `INSERT` auf `research_case`/`case_report`/`case_approval` |

Die Migration behauptet am Ende, dass **kein Superuser** eine RLS-geschützte Tabelle
besitzt — sonst bricht sie ab.

---

## 3. Drei Fehler, die nur die Tests fanden

Jeder davon wäre im Betrieb aufgeschlagen:

1. **Mein Owner-Wechsel traf auch die Resolver** — damit verloren `resolve_device`,
   `resolve_enrollment` und `resolve_admin` ihre Rolle `mb_resolver`, und die Härtung
   aus Migration 0007 war stillschweigend rückgängig gemacht. Der Consent-Test hat es
   gefangen.
2. **Das `consent_history`-Sequenzrecht fehlte** — der Trigger schreibt in eine
   Identity-Spalte. Der Fehler tritt erst auf, wenn der Trigger feuert, also erst im
   Betrieb.
3. **Der Audit-Trigger unterlag selbst FORCE RLS** und konnte nicht mehr schreiben.
   `row_security = off` hilft dort nicht — PostgreSQL verweigert es für einen Owner mit
   FORCE. Die Lösung ist eine enge `INSERT`-Policy für `mb_owner`: NOLOGIN, kein
   Mitglied einer API-Rolle, erreicht die Tabelle nur über den Trigger.

---

## 4. Belege

**Der Kern-Beweis**, gegen eine laufende Datenbank:

```
als mb_owner (Eigentümer, kein Superuser):
  ohne Kontext        -> 0 Zeilen      (vorher: alle)
  mit Kontext A       -> 1 Zeile
```

**Neue Tests** (`tests/rls_enforced.rs`, 3):
- die API-Rolle sieht ohne Kontext null Zeilen und mit Kontext nur ihren Tenant
- die API-Rolle kann **jeden** Schreibvorgang ausführen, den der Dienst ausführt
  (Device, Consent, Incident, Quarantäne mit Case+Verknüpfung+Audit, Fallliste,
  Übergang, Freigabe)
- der Tabelleneigentümer ist kein Superuser und seine Tabellen sind `forced`

**Bestand**: 87 Tests, 0 failed, Clippy 0, fmt sauber. Der SQL-Probe
`slice_c_probe.sql` läuft durch, inklusive Consent-History.

**CI**: beide Workflows grün.

---

## 5. Was der Fix für den Betrieb bedeutet

- Der Dienst **muss** als `mb_api` laufen, nicht als Migrator. Wer ihn mit dem
  Migrations-DSN startet, läuft als `mb_owner` — dann greift RLS zwar, aber er hat
  mehr Rechte als nötig.
- Fixtures und Seeds brauchen jetzt einen Tenant-Kontext. Zwei Tests mussten angepasst
  werden; das ist die ehrliche Konsequenz, keine Regression.
- Das Passwort `mb_api_local_dev_only` ist ein Platzhalter für lokale Läufe. In CI
  gehört es in ein Secret.

---

## 6. Was noch offen ist — mit konkreter Umsetzung

| # | Befund | Aufwand | Umsetzung |
|---|---|---|---|
| 2 | `object_digest` wird gespeichert, aber nie verglichen — zwei Freigaben für **verschiedene** Artefaktversionen zählen zusammen | klein | `Approval` um `object_digest` erweitern, `decide()` filtert auf den Digest der **aktuellen** Freigaberunde |
| 3 | Ein einziges `reject` blockiert einen Fall **dauerhaft** | klein | `decide()` betrachtet nur Entscheidungen ab dem letzten Zustandswechsel, oder ein `approve` nach `needs_more_evidence` überstimmt das Reject |
| 4 | Enrollment-Tests prüfen `finalize_enrollment`, deployt ist `finalize_enrollment_with_challenge` | klein | Tests umstellen, Nebenläufigkeit für die 6-Argument-Variante |
| 5 | `PUBLIC EXECUTE` auf `claim_enrollment`, `set_consent`, `finalize_*` | klein | Eine Migration mit `REVOKE ALL … FROM PUBLIC` je Funktion |

Dazu aus dem Gate unverändert offen: C-15c (Git-History), C-15d (Prozess-Logs),
C-12/C-13 (Slice D).

---

## 7. Was ich nicht behaupte

- **Kein Merge von #42 oder #44.** Beide warten auf Review (Gate §5: Fixes müssen
  erneut geprüft werden).
- **Kein Slice D.**
- **Keine Produktionsfreigabe.**
- Die Befunde 2–5 sind **nicht** behoben.
- `mb_api` hat ein Platzhalter-Passwort; das ist kein Produktions-Credential.

---

## 8. Ein Satz zur Einordnung

Der Befund des Reviewers war nicht „ein Bug", sondern eine falsche Zusicherung: Das
Projekt hat über mehrere PRs hinweg behauptet, RLS sei die zweite Schutzschicht. Sie
war es nicht — in keiner lauffähigen Konfiguration. Dass es niemandem auffiel, liegt
daran, dass alle schreibenden Tests als Eigentümer liefen und damit genau die Lücke
verdeckten, die sie hätten finden sollen.

Das ist der teuerste Typ Fehler: einer, den die eigene Teststrategie systematisch
unsichtbar macht.
