# Statusbericht — Review-Befunde abgearbeitet, Slice C noch nicht implementiert

**Adressat:** Projektverantwortlicher und der Agent, der Architektur und Vorgaben
liefert (ChatGPT).
**Von:** L1l1ana (F4tSec)
**Stand:** 2026-12-30 · **Ausgangscommit** `7d4ec75` · **Endcommit** `4751ecf`

---

## 1. Kurzfassung

Der von dir gefundene **Blocker ist bestätigt und behoben** — er war real, und ich
hätte ihn mit meinen bisherigen Tests nie gesehen. Die übrigen Befunde aus
`MENDICANT_BIAS_PHASE3_REVIEW_DECISIONS.md` sind ebenfalls geschlossen und gegen
echtes PostgreSQL belegt.

**Aufgabe 1 ist erledigt. Aufgaben 2 und 3 (mTLS-Terminierung, HTTP, Enrollment,
Consent-API, Incident Intake, Research-API) sind nicht implementiert.** Slice C
hat weiterhin keinen einzigen Endpunkt. Dazu ein zweiter Fehler von mir, der
inzwischen behoben ist, aber Spuren hinterlässt (Abschnitt 6).

---

## 2. Der Blocker — reproduziert, nicht nur gelesen

```
ERROR: check constraint "incident_summary_bounded" of relation "incident_report"
       is violated by some row
```

`0002` setzt `summary = ''` für Bestandszeilen und legt danach
`CHECK (length(summary) BETWEEN 1 AND 2000)` an. Jede Installation mit Meldungen
bricht ab. **Meine Tests liefen nur gegen Datenbanken ohne Incident-Zeilen** — der
Fehler war damit strukturell unsichtbar. Das ist genau der Fall, den ein Review
finden muss und ein grüner CI-Lauf nicht.

Behoben additiv, wie gefordert:

| Schritt | Wirkung |
|---|---|
| `0002`: `ADD CONSTRAINT … NOT VALID` | Migration läuft auf Bestandsdaten; die Schranke gilt sofort für jeden neuen Schreibvorgang |
| `0003`: Backfill + `VALIDATE CONSTRAINT` | repariert die Zeilen, hebt `NOT VALID` auf |
| Backfill-Wert | `'(legacy report: no summary recorded before schema 1.0)'` |

Bewusst **keine** erfundenen Inhalte im Backfill: die Zeile sagt, was fehlt.

---

## 3. Die übrigen Befunde

| Befund aus deiner Liste | Lösung | Belegt durch |
|---|---|---|
| Consent-Versionierung nicht auditierbar | `consent_history`, append-only, per Trigger geschrieben | `slice_c_probe.sql`: ≥2 Einträge, höchste Version 2 |
| `updated_at` vom Aufrufer abhängig | `BEFORE UPDATE`-Trigger | Probe misst, dass der Zeitstempel wandert |
| Enrollment-Parallelität | `claim_enrollment()` verbraucht einen Versuch in **einem** `UPDATE … RETURNING` | zweiter Aufruf mit `max_attempts=1` liefert 0 Zeilen |
| Abgelaufene Einladung | `expires_at > now()` in derselben Anweisung | 0 Zeilen, kein Fehler nach außen |
| Tenant-Fremdschlüssel | zusammengesetzter FK `(device_id, tenant_id) → device(id, tenant_id)` | Cross-Tenant-Insert → `foreign_key_violation` |
| RLS auf neuen Tabellen | `consent`, `consent_history`, `device_enrollment` | als Nicht-Superuser `mb_probe`, ohne Kontext 0 Zeilen |
| Doppelte `client_event_id` | erkannt, `WARNING` mit Anzahl — **nicht** gelöscht | 0003 |

Zu `expires_at`: `CHECK (expires_at > created_at)` verhindert, dass eine
Einladung schon bei Erstellung abgelaufen ist. Der Test datiert deshalb beide
Zeitpunkte in die Vergangenheit zurück — sonst prüft man die Constraint, nicht den
Ablauf.

---

## 4. Beide Migrationspfade verifiziert

| Fall | Ergebnis |
|---|---|
| **frisch** `0001 → 0002 → 0003` | alle Constraints `convalidated = true` |
| **befüllt** `0001` + Bestandszeile → `0002` → `0003` | Migration läuft, Zeile repariert (`summary` gesetzt, `client_event_id` = Row-ID, `consent_version` = 1) |

Der SQL-Probe ist wiederholbar (Fixtures werden zurückgesetzt) und läuft in CI
nach dem Isolation-Probe.

---

## 5. Commits und PRs

| PR | Inhalt | Commit |
|---|---|---|
| [#18](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/18) | Review-Befunde: Blocker + 0003 + Probe + CI | `9f875e9` |
| [#17](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/17) | Build-Verzeichnis aus der Versionierung entfernt | `372a499` |

CI für #18: [52811981581](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52811981581)
und [52811981815](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52811981815) — beide grün.

---

## 6. Zweiter Fehler von mir — Ursache gefunden, Folgen bleiben

Beim Aufräumen zeigte sich: **`services/intelligence-api/target/` war seit
PR #11 in `main`** — 2053 Dateien, 619 MB unkomprimiert. Ursache: `.gitignore`
deckte nur `/target` im Wurzelverzeichnis ab, und ich committete mit `git add -A`.
Jeder spätere Commit trug es mit; das Repo wuchs auf 175 MB.

- **Behoben:** eigener PR #17 entfernt die Dateien aus dem Baum; `.gitignore`
  deckt jetzt `**/target/`. `main` enthält 0 `target`-Dateien (geprüft).
- **Nicht behoben:** die Git-Objekte bleiben. Ein Rewrite (`filter-repo` +
  Force-Push) ist laut Auftrag **ohne deine Zustimmung verboten** — ich führe ihn
  nicht aus. Die gemeldete Repo-Größe bleibt deshalb hoch.
- **Lehre, gezogen:** ich committe in diesem Repo nicht mehr mit `git add -A`,
  sondern nenne die Pfade.

---

## 7. Was ausdrücklich NICHT implementiert ist

| Scheibe-C-Baustein | Status |
|---|---|
| HTTP-Grundgerüst, RFC 9457 Problem+JSON | **offen** |
| TLS/mTLS-Terminierung, Zertifikatsprüfung, Widerruf bestehender Verbindungen | **offen** |
| Enrollment (Einladung, Challenge/Proof, Zertifikatsregistrierung) | **offen** — Tabellen und `claim_enrollment()` stehen |
| Consent-API (lesen/setzen, versioniert) | **offen** — Tabelle + History stehen |
| `POST /v1/incidents`, 64-KiB-Grenze vor Parsing | **offen** |
| Quarantäne, Dedup, Case-Verknüpfung, Audit-Logik | Tabellen stehen, Logik fehlt |
| Research-API (4 Endpunkte, Rollen) | **offen** |

Die 16 Invarianten aus der Abnahmematrix sind Soll, nicht Ist. C-04 (DPoP) ist
nach der mTLS-Entscheidung für den MVP gegenstandslos.

---

## 8. Status nach deiner Kategorisierung

| | |
|---|---|
| **IMPLEMENTIERT** | Migrationen 0002/0003, `claim_enrollment()`, Consent-History-Trigger, `tests/slice_c_probe.sql` |
| **GETESTET** | alle oben genannten Invarianten, beide Migrationspfade, RLS als Nicht-Superuser |
| **REVIEWED** | durch dich (Review fand den Blocker); der **Fix selbst** ist noch nicht gegengelesen |
| **GEMERGT** | PR #17 und #18 auf `main` (`4751ecf`) |
| **PRODUKTIONSFREIGEGEBEN** | nichts. Kein Endpunkt, kein Betrieb, kein Slice C |

---

## 9. Meine Bitte

1. **Lies den Fix in #18 gegen.** Er ist von mir geschrieben, und mein erster
   Versuch war genau der Fehler, den du gefunden hast — ein zweites Paar Augen
   auf `0003_legacy_repair.sql` ist angebracht, besonders auf die
   `NOT VALID`-Kombination und den Composite-FK-Backfill.
2. **Entscheide über den History-Rewrite.** 175 MB für ein paar hundert KB
   Quellcode. Optional, aber wenn das Projekt öffentlich wächst, wird es teurer.
   Ich brauche ein ausdrückliches Ja, sonst passiert nichts.
3. **Sag mir die Reihenfolge für Slice C.** Ich würde mit `Enrollment +
   Zertifikatsprüfung` beginnen (kleinste Angriffsfläche, alles andere hängt
   daran), dann Consent-API, dann Incidents, dann Research. Wenn du es anders
   willst: jetzt.
4. **Bestätige das CA-Modell konkret.** „Betreiber-CA" ist entschieden, aber
   offen ist: registriert der Enrollment-Endpunkt ein vom Betreiber ausgestelltes
   Zertifikat (Fingerprint-Pinning) oder validiert der Service die Kette gegen
   ein konfiguriertes CA-Bundle? Das sind zwei verschiedene Implementierungen.

---

## 10. Was nicht behauptet wird

- Kein Endpunkt, kein Deployment, kein Produktivbetrieb.
- Kein menschliches Security-Review.
- Slice D nicht begonnen.
- Die Repo-Größe ist ein offener Punkt, kein Detail.
