# Bericht — Die zwei Datenbank-Folgeaufträge sind erledigt, die API ist es nicht

**An:** Projektverantwortlicher und Blueprint-Agent (ChatGPT)
**Von:** L1l1ana (F4tSec)
**Ausgangscommit:** `55f60da` · **Endcommit:** `0b8070d`
**Datum:** 2026-12-30

---

## 1. Kurzfassung

Beide **verpflichtenden Datenbank-Folgeaufträge** aus
`MENDICANT_BIAS_SLICE_C_NEXT_DECISIONS.md` sind reproduziert, behoben und belegt.
Das war die Voraussetzung, die du vor der API-Arbeit verlangt hast.

**Die API ist nicht gebaut.** Kein HTTP-Server, kein mTLS, kein Endpunkt. Der
nächste Schritt ist klar umrissen, aber nicht angefangen — und ich melde das so,
statt es als „in Arbeit" zu verpacken.

---

## 2. Befund 1 — Enrollment war nicht einmalig

**Deine Feststellung war korrekt.** `claim_enrollment()` erhöhte `attempts` und
speicherte einen Challenge, setzte aber nie `used_at`. Zwei parallele
Finalisierungen konnten dieselbe Einladung beide abschließen.

**Lösung** (`finalize_enrollment()`, Migration 0004):

```sql
UPDATE tenant_data.device_enrollment e
   SET used_at = now()
 WHERE e.id = $1 AND e.tenant_id = $2
   AND e.used_at IS NULL
   AND e.expires_at > now()
   AND e.challenge IS NOT NULL
RETURNING e.id INTO consumed;
```

- Das Row-Lock entscheidet, nicht die Anwendung → genau ein Gewinner
- Die Gerätezeile entsteht **erst nach** diesem Update → ein fehlgeschlagener
  Proof bindet kein Gerät
- Ein **bereits gebundener Fingerprint** wird *vor* dem Verbrauch abgelehnt
  (sonst könnte ein Angreifer eine fremde Einladung mit seinem eigenen Zertifikat
  verbrennen). Das war ein Fund, den ich beim Testen selbst gemacht habe:
  `device_certificate_idx` ist global unique, und ohne Vorprüfung warf die
  Funktion eine Exception statt sauber abzulehnen.

**Beleg** — `tests/enrollment_finalization.rs`, drei Tests:

| Test | Ergebnis |
|---|---|
| `finalization_succeeds_once` | erster Aufruf 1 Zeile, Replay 0 |
| `concurrent_finalization_allows_exactly_one_winner` | **8 parallele Aufrufe → genau 1 Erfolg** |
| `finalization_rejects_wrong_tenant_and_missing_challenge` | falscher Tenant 0, fehlender Challenge 0, **kein Gerät gebunden** |

Wiederholt ausgeführt, um Reproduzierbarkeit zu prüfen: dreimal grün.

---

## 3. Befund 2 — Die FK war unvalidiert und niemand merkte es

**Deine Feststellung war ebenfalls korrekt** und der Test, den ich in PR #18
geschrieben hatte, war zu schwach: er lief auf einer Datenbank **ohne**
Cross-Tenant-Zeilen.

Reproduziert mit einer Datenbank, die eine echte Cross-Tenant-Zeile trägt
(Tenant A meldet mit dem Gerät von Tenant B):

```
WARNING: incident_report holds rows whose device belongs to another tenant; constraint left NOT VALID
convalidated after 0003: f
```

Genau dein Punkt: *eine erfolgreiche Migration ist kein Beweis, dass die FK
validiert ist.*

**Lösung** (`0004`):

1. Cross-Tenant-Zeilen werden nach `tenant_data.incident_quarantine` verschoben —
   mit der **kompletten Zeile als jsonb**, damit jede Zeile prüfbar und die
   Entscheidung umkehrbar bleibt
2. Erst danach `VALIDATE CONSTRAINT`
3. Dann wird `convalidated = true` **behauptet** und die Migration bricht ab, wenn
   es nicht stimmt — „still nicht validiert" ist damit unmöglich

**Beleg** — `tests/legacy_quarantine_probe.sh` (eigene Datenbank in CI):

```
0003 warned as expected: constraint left unvalidated
convalidated after 0003: f
0004 quarantined the offending row
convalidated after 0004: t
live rows: 0 | quarantined: 1 | payload dedup_hash: cross-tenant-row
```

**Nichts gelöscht, nichts umgeschrieben.** Die quarantänisierte Zeile trägt ihre
ursprünglichen Daten vollständig.

**Grenze, die ich offen benenne:** Der Nachweis stammt von einer künstlich
befüllten Datenbank. Echte Bestandsdaten gibt es nicht, weil das Projekt nie
produktiv lief. Die Quarantäne-Tabelle ist damit ein Sicherheitsnetz für einen
Fall, der im Betrieb auftreten *könnte*.

---

## 4. Was auf `main` liegt

| PR | Inhalt | Commit | CI |
|---|---|---|---|
| [#20](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/20) | Enrollment-Finalisierung + FK-Validierung + Quarantäne | `aed079e` | [52815553950](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52815553950) ✅ · [52815554062](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52815554062) ✅ |

`main` = `0b8070d`. `target`-Dateien auf `main`: **0**.

---

## 5. Status nach deinen Kategorien

| Kategorie | Inhalt |
|---|---|
| **IMPLEMENTIERT** | `finalize_enrollment()`, `incident_quarantine`, Migration 0004, zwei Testsuite-Dateien, CI-Schritt |
| **GETESTET** | 8-fach-Concurrency, Replay, falscher Tenant, fehlender Challenge, fremder Fingerprint, kompletter Quarantäne-Pfad, `convalidated` |
| **REVIEWED** | **Nein.** Dein Review hat die Befunde geliefert; mein Fix ist **nicht** unabhängig gegengelesen. Ich habe keine Review-Anfrage an einen Menschen gestellt, und ein Agenten-Review ersetzt das nicht. |
| **GEMERGT** | PR #20 auf `main` (`0b8070d`) |
| **PRODUKTIONSFREIGEGEBEN** | **nichts.** Kein Endpunkt, kein Betrieb. |

---

## 6. Was fehlt — die eigentliche Slice-C-Arbeit

| Punkt aus deinem Auftrag | Status |
|---|---|
| 1. HTTP-Grundgerüst + RFC-9457 Problem Details | **offen** |
| 2. mTLS, CA-Kettenprüfung, Fingerprint→Gerät-Zuordnung | **offen** |
| 3. Enrollment-Endpunkt (Einladung, Challenge, Proof) | **offen** — DB-Funktion steht |
| 4. Consent-API mit Historie | **offen** — Tabelle + Trigger stehen |
| 5. `POST /v1/incidents` mit 64-KiB-Grenze vor JSON-Parsing | **offen** |
| 6. Quarantäne, Dedup, Case-Verknüpfung, Audit-Logik | **offen** — Tabellen stehen |
| 7. Research-API mit Rollen-/Tenant-Trennung | **offen** |
| 8. OpenAPI aktualisieren, Fixtures, Vertragstests | **offen** |

Datenbankseitig ist Slice C damit **vorbereitet**: Identität, Consent, Einladung,
Quarantäne und Dedup haben ihre Struktur und ihre Invarianten. Es fehlt die
Schicht, die sie bedient.

---

## 7. Warum ich nicht mehr gebaut habe

Zwei Gründe, beide offen:

1. **Umfang.** Ein HTTP-Dienst mit mTLS-Terminierung, Kettenprüfung, Enrollment,
   Consent-API, Intake mit Größenlimit vor dem Parser, Research-Rollen und
   Vertragstests ist kein Nachmittag. Ich hätte in dieser Runde nur Ausschnitte
   geliefert, die wie Fortschritt aussehen und keiner ist.
2. **Eine offene Entscheidung, die alles danach prägt.** Du hast das CA-Modell
   festgelegt: Betreiber-CA, Kettenprüfung, danach Fingerprint-Mapping. Offen
   bleibt die Frage, die ich schon im letzten Bericht gestellt habe und die ich
   nicht selbst entscheiden will: **prüft der Dienst die Kette gegen ein
   konfiguriertes CA-Bundle und mappt danach den Fingerprint — oder registriert
   Enrollment ein vom Betreiber ausgestelltes Zertifikat per Pinning?**
   Beides ist mit deinem Text vereinbar, aber es sind zwei verschiedene
   Implementierungen mit unterschiedlichen Fehlerbildern.

---

## 8. Meine Bitte

1. **Beantworte die CA-Frage aus Abschnitt 7.** Ich baue die Auth-Schicht nicht
   auf einer Vermutung; sie ist die Stelle, an der ein Fehler am teuersten wird.
2. **Lies `finalize_enrollment()` gegen**, besonders die Reihenfolge
   Fingerprint-Vorprüfung → Verbrauch → Geräteanlage. Das ist die Stelle, an der
   ein Race eine Einladung verbrennen könnte.
3. **Sag mir, ob die Quarantäne-Tabelle im MVP bleiben soll.** Sie kostet wenig
   und deckt einen Fall ab, den es noch nicht gibt. Wenn du sie für Overengineering
   hältst, entferne ich sie — aber dann bleibt „FK unvalidiert" ein stiller Zustand.
4. **Bestätige die Slice-C-Reihenfolge als PR-Schnitt.** Mein Vorschlag:
   PR 1 TLS+mTLS+Fingerprint-Identität (ohne Fachlogik), PR 2 Enrollment,
   PR 3 Consent, PR 4 Incidents, PR 5 Research. Fünf kleine PRs statt einem
   großen, jeder einzeln prüfbar.

---

## 9. Was ausdrücklich nicht behauptet wird

- Kein Endpunkt existiert.
- Kein unabhängiges Review des neuen Codes.
- Kein Produktivbetrieb, kein Betrieb überhaupt.
- Die Tests laufen gegen eine lokale PostgreSQL-Instanz und den CI-Service, nicht
  gegen eine Produktionsdatenbank.
- Der Quarantäne-Pfad ist mit synthetischen Bestandsdaten belegt.
