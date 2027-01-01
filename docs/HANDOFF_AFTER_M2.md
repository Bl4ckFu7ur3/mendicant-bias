# Handoff — Stand nach M2

**Von:** F4tSec / L1l1ana · **Datum:** 2026-12-31
**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**Basis:** `main = fdcec98` · keine offenen PRs

---

## 1. Ausgangslage dieses Abschnitts

Nach dem M2-Bericht (`docs/M2_FINAL_REPORT.md`, `main = f7c5f1f`) lagen **keine weiteren
Auftragspakete** vor. Ein M3-Dokument existiert weder auf der Platte (`Repo10`, `Repo11`
enthalten nur C15- und M1-Pakete) noch im Repository (`docs/ROADMAP.md` kennt Phasen, keine
M1/M2/M3).

Die Arbeit lief deshalb gegen die im M2-Bericht **selbst dokumentierte Liste offener
Punkte**, in Risikoreihenfolge. Diese Entscheidung ist meine, nicht deine.

---

## 2. Was seither entstanden ist

| PR | Inhalt | Migration |
|---|---|---|
| [#52](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/52) | Consent an eine veröffentlichte Fassung gebunden | `0017` |
| [#53](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/53) | Rate-Limits pro Identität (claim, complete, intake) | — |
| [#54](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/54) | `make check-service` / `check-all` — deckt den Service ab | — |
| [#55](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/55) | Enrollment-Signatur an ihren Zweck gebunden | — |
| [#56](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/56) | CRL-Prüfung im Handshake | — |
| [#57](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/57) | Slice D: read-only Feed | `0018` |
| [#58](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/58) | Öffentlicher Listener (nur Feed) | — |
| [#59](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/59) | Feed-Vertrag an die Implementierung angeglichen | — |

---

## 3. Implementiert

**Consent.** `consent_document` registriert veröffentlichte Texte mit SHA-256 des exakten
Wortlauts. Consent-Zeilen tragen `document_version` **und** `document_digest`. `set_consent`
lehnt nicht registrierte Versionen ab. Damit ist „Version 7" nicht mehr bedeutungslos.

**Rate-Limits.** Token-Bucket pro Identität: claim 5 (deckt sich mit dem Attempt-Budget der
Einladung), complete 3, intake 30/s, feed 60. 429 mit `Retry-After`. In-Memory, pro Prozess —
N Instanzen multiplizieren das Budget; ein geteilter Zähler ist **nicht** gebaut.

**Enrollment-Signatur.** Signiert wird `mendicant-bias/enrollment/v1|<challenge>` statt der
rohen Challenge. Ein Test nagelt fest, dass die alte Form nicht mehr verifiziert.

**CRL.** Signatur-gegen-CA geprüft, Gültigkeitsfenster geprüft, in `verify_client_cert`
ausgewertet, bei Dateiänderung neu geladen. Ohne CRL unverändertes Verhalten.
**OCSP ist nicht implementiert** — `MB_OCSP_URL` stoppt den Dienst beim Start.

**Slice D.** Zwei Lese-Endpunkte, `approved`-Filter in der Datenbankfunktion,
Cursor-Pagination, `publish_from_case` verlangt `published` **und** zwei verschiedene
Curatoren über den aktuellen Digest. Ein nicht freigegebener Datensatz ist von einem
fehlenden nicht unterscheidbar.

**Öffentlicher Listener.** Eigener Port, TLS ohne Client-Auth, eigener Router (nur Feed +
`/healthz`), eigener Rate-Limiter, standardmäßig aus, Wildcard-Bind nur mit ausdrücklicher
Bestätigung.

**Prüf-Infrastruktur.** `make check` deckt nur den Workspace. Der Service ist kein
Workspace-Mitglied, und seine DB-Tests überspringen sich ohne Variablen und zählen als
bestanden — zweimal in diesem Projekt hieß ein grüner Lauf „nichts wurde getestet". Jetzt
gibt es `check-service` und `check-all`, die ohne Datenbank **laut scheitern**.

---

## 4. Validiert (mit Belegen)

| Prüfung | Ergebnis |
|---|---|
| Service-Tests (mit DB, beide Rollen) | **142, 0 failed** |
| Agent-Tests | **108, 0 failed** |
| `make check-all` (frische DB) | beide Hälften grün, 3 SQL-Probes |
| Clippy `-D warnings` · fmt | 0 · sauber (beide Crates) |
| Fresh install `0001→0018` | bestanden |
| OpenAPI 3.1.2 | validiert |
| Secret-Scan | 193 Dateien, keine Treffer |

**Live-Test des öffentlichen Listeners** — ein laufender Prozess, echte Zertifikate, echte
Aufrufe:

| Prüfung | Ergebnis |
|---|---|
| `/healthz` auf `:8444` **ohne** Client-Zertifikat | 200 |
| Feed ohne Zertifikat | 200, **nur** der `approved` Record |
| Draft per ID | 404 (ununterscheidbar von „existiert nicht") |
| Fremde Route auf dem öffentlichen Port | 404 |
| `POST` auf die Feed-Route | 405 |
| mTLS-Port `:8443` ohne Zertifikat | Handshake abgelehnt |
| 65 Anfragen in Folge | 61× 200, 4× 429 |

**Das ist der einzige Live-Beleg im ganzen Projekt.** Alles andere ist gegen eine Datenbank
und über HTTP-Handler-Tests geprüft, nicht gegen einen laufenden Dienst.

---

## 5. Nicht freigegeben — und warum

**Kein unabhängiges Review dieser acht PRs.** Der M2-Review deckte den Stand bis `f7c5f1f`
ab. Die Änderungen seither — Consent-Dokumente, Rate-Limits, Domain-Separation, CRL,
Slice D, öffentlicher Listener — hat **niemand außer mir geprüft**. Das ist die größte
Lücke im aktuellen Stand und sollte der nächste Schritt sein.

**Kein Deployment, keine Produktionsfreigabe.** Der Live-Test lief auf `127.0.0.1` mit einem
Wegwerf-Zertifikat für `localhost` und wurde danach abgebaut.

---

## 6. Offen (mit meiner Einschätzung)

| # | Punkt | Severity | Anmerkung |
|---|---|---|---|
| 1 | **Kein Review der acht PRs** | **hoch für den Prozess** | Ein zweiter Reviewer müsste Consent-Dokumente, CRL und den öffentlichen Listener prüfen |
| 2 | Consent ist eine **Operator-Erklärung**, kein Akt des Endnutzers | mittel | Dafür bräuchte es eine menschliche Identität (Web-Login), die es nicht gibt — Designfrage, kein Bug |
| 3 | Key-Bindung **pro Claim**, nicht pro Einladung | niedrig | Der Schlüssel wird beim ersten Claim gesetzt und nicht überschrieben; die Challenge ist erneuerbar |
| 4 | Rate-Limits sind **pro Prozess** | mittel | Mehrere Instanzen multiplizieren das Budget; geteilter Zähler fehlt |
| 5 | C-13 / C-14 aus dem C-15-Gate | offen | nicht angefasst |
| 6 | Ein End-to-End-Test **Client ↔ Server** fehlt | mittel | Client und Server sind je für sich getestet, nie zusammen |

---

## 7. Konkrete Bitte

Drei Fragen, deren Antwort den nächsten Schritt bestimmt — keine davon kann ich selbst
entscheiden:

1. **Wer prüft die acht PRs?** Soll ich einen gezielten Review-Auftrag mit genauem Scope
   (Consent-Dokumente, CRL-Handshake, öffentlicher Listener) formulieren, oder kommt das
   Paket von dir?

2. **Ist OCSP wirklich nicht gefordert?** Ich habe es bewusst nicht gebaut und
   `MB_OCSP_URL` zu einem Startfehler gemacht. Wenn OCSP Teil der Abnahme ist, sag es —
   dann ist es eine eigene, größere Aufgabe (Responder-Transport, signierte Antworten,
   Nonce, Cache).

3. **Was ist M3?** Ohne Spezifikation habe ich gegen das eigene Backlog gearbeitet. Wenn M3
   etwas anderes umfasst, sag es mir — sonst arbeite ich als nächstes am End-to-End-Test
   Client ↔ Server, weil das die letzte ungeprüfte Verbindung ist.
