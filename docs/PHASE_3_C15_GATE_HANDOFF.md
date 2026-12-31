# Abschlussbericht — C-15-Gate: PR gebaut, unabhängiges Review durchgeführt, nicht freigegeben

**Auftraggeber:** E1n (F4tSec) · **Paket:** `MENDICANT_BIAS_C15_REVIEW_GATE_PACKAGE.zip`
**Stand:** 2026-12-31

---

## 1. Nach Gate §7 — die geforderten Punkte

| | |
|---|---|
| **1. Base-Commit** | `316caa7` (main nach PR #40) |
| **2. Final-Commit** | `fd91c7d` (Branch `fix/body-limit-before-identity`) |
| **3. PR** | [#42](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/42) — **Status: offen, NICHT gemergt** |
| **4. Tests** | 93 im Service, 0 failed (Lauf **mit** Datenbank), Clippy 0, fmt sauber, `make check` grün |
| **5. Streaming-Beweis** | siehe Abschnitt 4 |
| **6. Reviewer** | **ein KI-Agent** (deepseek-v4.1-flash, eigener Kontext, read-only Checkout) — **kein Mensch** |
| **7. Matrix** | aktualisiert, C-15 in vier Aussagen aufgeteilt |
| **8. Produktion** | **kein Deployment, keine Produktionsfreigabe, kein Slice D** |

---

## 2. Was der PR behebt

**Der Befund aus dem Gate war berechtigt.** `early_body_limit` prüfte nur den
`Content-Length`-Header; ohne Header ging es direkt zur Identitätsauflösung.

`enforce_body_limit` sammelt den Body jetzt durch `http_body_util::Limited`, begrenzt
auf 65536 Bytes, unabhängig von deklarierter Länge. Kein unbegrenztes Puffern. Der
Layer liegt außen auf **allen drei** Routern.

### Zwei weitere Fehler, die beim Bauen des Beweises auffielen

1. **`serve.rs` mountete zwei der drei Router nie.** Enrollment und Admin waren
   gebaut, getestet — und im laufenden Dienst nicht erreichbar.
2. **Der Enrollment-Router wurde bei meinem eigenen Umbau gelöscht** und fiel nur auf,
   weil der neue Test ihn nicht importieren konnte.

Beides behoben.

---

## 3. Das unabhängige Review — und was es gefunden hat

Ein zweiter Agent mit eigenem Kontext, eigenem Checkout (`/tmp/rev-gate`, read-only),
striktem Nicht-Ändern-Auftrag. Laufzeit 4,5 Minuten, 25 API-Aufrufe.

**Sein Urteil:** Der Body-Limit-Fix ist korrekt und schließt die Lücke wirklich. Der
gravierendste Befund liegt woanders.

### Ich habe die Befunde gegen die laufende Datenbank geprüft, nicht nur gelesen:

| # | Befund | Severity | Von mir verifiziert |
|---|---|---|---|
| 1 | **RLS ist in jeder lauffähigen Variante wirkungslos.** `relforcerowsecurity = false` auf allen 10 Tabellen; der Dienst läuft mit demselben DSN wie der Migrator, also als Owner — und ein Owner umgeht jede Policy. Zusätzlich hat `mb_incident_write` **kein** `USAGE` auf Schema `audit`, kann also als Least-Privilege-Rolle gar nicht schreiben. | **hoch** | **ja** — `relforcerowsecurity` überall `false`, `has_schema_privilege` für `audit` = false |
| 2 | `object_digest` wird gespeichert, aber nie verglichen: zwei Freigaben für **verschiedene Artefaktversionen** zählen zusammen. Die Zusage „an approval cannot be replayed against a changed case" ist faktisch falsch. | mittel | **ja** — `Approval` trägt den Digest nicht, `decide()` sieht ihn nie |
| 3 | Ein einziges `reject` blockiert den Fall **dauerhaft**: `decide()` liefert Conflict ohne Zeitbezug, die Tabelle ist append-only. | mittel | **ja** — Code gelesen |
| 4 | „Zwei verschiedene Menschen" ist real „zwei verschiedene Zertifikate" — ohne OIDC nicht prüfbar. | niedrig | ja, Design-Grenze |
| 5 | Meine Schärfe-Notiz im Testfile sei falsch begründet. | niedrig | **teilweise** — siehe unten |

### Zum Befund 5, der gegen mich geht

Der Reviewer behauptet, ohne `enforce_body_limit` würden die Device-Tests rot (500).
**Ich habe nachgemessen: sie bleiben grün** (413, 0 Lookups). Seine Aussage ist falsch.

Aber: Ich kann **nicht erklären**, warum axum dort so früh ablehnt. Deshalb habe ich
die Notiz im Testfile entschärft — sie behauptet keine Erklärung mehr, sondern
benennt die Messung als Beobachtung und stellt klar, dass die Device-Tests die beiden
Wachen nicht unterscheiden und der Admin/Enrollment-Fall der scharfe ist.

**Was ich daraus mitnehme:** Ein Test, der nicht zwischen zwei Schutzschichten
unterscheidet, ist ein schwacher Test — auch wenn er grün ist.

---

## 4. Der Streaming-Beweis (Gate-Punkt 5)

```
small:     size=100     status=500 lookups=1   (Middleware läuft, DB fehlt)
at-limit:  size=65536   status=500 lookups=1   (genau am Limit: durchgelassen)
over:      size=65537   status=413 lookups=0   (abgelehnt, kein Lookup)
way-over:  size=200000  status=413 lookups=0
```

Zusätzlich getestet: Bodies **ohne** `Content-Length` (Stream ohne `size_hint` über
`unfold`), ein Stream, der nach zu viel Daten stehenbleibt (wird in < 5 s beantwortet,
nicht erwartet), und derselbe Fall auf dem Enrollment-Router.

**Warum das mehr ist als ein Statuscode-Test:** `AppState` zählt
Identitätsauflösungen. Meine erste Fassung trug keinen Fingerprint — die Middleware
antwortete 401, *bevor* sie zählte, und die Tests wären aus dem falschen Grund grün
gewesen. Das ist behoben; jeder Fixture trägt jetzt einen Fingerprint.

---

## 5. Was ich nicht behaupte

- **Kein menschliches Review.** Der Reviewer ist ein KI-Agent. Nach Gate §5 ist damit
  die Bedingung „zweiter Reviewer mit eigener Identität" formal erfüllt, die Bedingung
  „unabhängige Person" **nicht**.
- **Kein Merge.** Der PR bleibt offen, bis ein Reviewer ihn freigibt.
- **Kein Slice D.**
- **Keine Produktionsfreigabe.**
- **Die RLS-Zusage im Sicherheitsmodell gilt derzeit nicht.** Das ist der wichtigste
  Satz dieses Berichts.

---

## 6. Die offene Matrix

| | |
|---|---|
| erfüllt | 12 + C-15a, C-15b |
| abweichend | C-04 (DPoP → mTLS) |
| **offen** | C-12, C-13 (Slice D) · C-15c (Git-History) · C-15d (Prozess-Logs) |
| **neu offen durch das Review** | **RLS als zweite Schicht** — nicht mehr als erfüllt zu betrachten, bis `FORCE ROW LEVEL SECURITY` und die Grants stehen |

---

## 7. Empfohlene Reihenfolge für die Fixes

Jeder Fix in einem eigenen PR, jeder erneut vom Reviewer zu prüfen (Gate §5):

1. **RLS wirklich durchsetzen**: `ALTER TABLE … FORCE ROW LEVEL SECURITY` auf allen
   `tenant_data`-Tabellen, plus die fehlenden Grants (`USAGE` auf `audit`, INSERT auf
   `research_case`/`case_report`/`case_approval`). Danach müssen **alle** Integrationstests
   als Least-Privilege-Rolle laufen, nicht als Owner — sonst bleibt der Befund unsichtbar.
   Das ist der größte Einzelposten und wird einige Tests brechen, weil sie heute Owner-Rechte
   annehmen.
2. **`object_digest` in die Entscheidung ziehen**: nur Freigaben desselben Digests zählen.
3. **Reject entblockbar machen**: ein späteres `approve` nach `needs_more_evidence` muss
   das frühere `reject` überstimmen dürfen, mit Zeitbezug.
4. **Enrollment-Tests auf die deployte Funktion umstellen** (`finalize_enrollment_with_challenge`),
   inklusive Nebenläufigkeit.
5. **`PUBLIC EXECUTE` auf die übrigen Funktionen** revoken, konsistent zu den Resolvern.

---

## 8. Was ich zusätzlich nicht behaupte

Siehe Abschnitt 5. Ergänzend: Ich habe die SQL-Proben des Reviewers nicht alle
nachgefahren; verifiziert habe ich Befund 1 (FORCE RLS, Grants), Befund 2
(`object_digest`), Befund 3 (Reject) und Befund 5 (Gegenmessung).
