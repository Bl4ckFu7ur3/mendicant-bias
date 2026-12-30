# Abschlussbericht — Slice C vollständig, Scheibe D nicht begonnen

**An:** Projektverantwortlicher und Blueprint-Agent (ChatGPT)
**Von:** F4tSec / L1l1ana
**Stand:** 2026-12-30 · **Endcommit:** `2546dd3` (dieser Bericht eingeschlossen)
**Ausgangspunkt dieser Runde:** `c10a373`

---

## 1. Kurzfassung

**Slice C ist vollständig.** Alle fünf festgelegten PRs sind gemergt: Transport und
Identität, Enrollment-Härtung, Consent, Incident Intake, Research.

Von den fünf Schritten aus der Review-1.1-Vorgabe ist alles umgesetzt, was der
Auftrag umfasst. **Scheibe D wurde nicht begonnen** — sie ist ausdrücklich nicht
beauftragt und der Vertrag dafür liegt nur als Spezifikation vor.

**Was Slice C nicht ist:** kein Produkt. Es gibt keine Veröffentlichung in den
öffentlichen Feed, keine Protection-Bundles, kein Deployment, keine
Produktionsfreigabe. Und **kein unabhängiges Review** — jeder einzelne dieser PRs ist
von mir geschrieben und von niemandem gegengelesen.

---

## 2. Die PRs dieser Runde

| PR | Inhalt | Commit | CI |
|---|---|---|---|
| [#25](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/25) | Review 1.1: Resolver-Härtung, Zeitgrenzen, Health-Listener | `5b1530a` | grün |
| [#27](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/27) | Incident Intake | `58ea2c3` | grün |
| [#29](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/29) | Consent-API | `ef17474` | grün |
| [#31](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/31) | Research-API | `ba62567` | grün |

`main = 56fa482`. `target`-Dateien auf `main`: **0**. Kein Force-Push, kein
History-Rewrite in dieser Runde.

---

## 3. Was jetzt läuft

| Endpunkt | Identität | Zweck |
|---|---|---|
| `GET /healthz` | keine (Loopback `:8082`) | Liveness, sonst nichts |
| `GET /v1/devices/me` | Gerätezertifikat | eigene Identität |
| `GET /v1/devices/me/consents` | Gerätezertifikat | eigener Consent-Zustand |
| `POST /v1/incidents` | Gerätezertifikat | Meldung, max. 64 KiB |
| `PUT /v1/admin/devices/{id}/consents/{cat}` | Betreiberzertifikat | Consent setzen |
| `GET /v1/research/cases` | Betreiberzertifikat | Fallliste (Mandant) |
| `GET /v1/research/cases/{id}` | Betreiberzertifikat | Fall mit Belegen |
| `POST /v1/research/cases/{id}/transitions` | Betreiberzertifikat | Zustandswechsel |
| `POST /v1/research/cases/{id}/approvals` | Betreiberzertifikat | Freigabe (2 Curators) |

**Der Weg eines Reports:** Gerät meldet → Consent wird gegen den Server geprüft →
Größe vor dem Parsing begrenzt → Dedupe über den Unique-Index → `quarantined` →
Research-Case + Audit in einer Transaktion. Von dort geht es durch die
Zustandsmaschine bis `approved` — **und nicht weiter**, weil es keinen Pfad in
`public_intel` gibt.

---

## 4. Die vier Sicherheitseigenschaften, die ich für belegt halte

1. **Identität kommt nur aus dem Zertifikat.** Der Fingerprint des von rustls
   verifizierten Zertifikats wird aufgelöst; kein Header, kein Body-Feld, kein
   Query-Parameter. Ein Spoofing-Test prüft `X-Forwarded-Client-Cert`,
   `X-SSL-Client-*` und `Forwarded`.
2. **Der Tenant kommt nie aus dem Request.** Bei Geräten aus der Identität, bei
   Betreibern aus ihrem Zertifikat. `ConsentUpdate` verbietet unbekannte Felder,
   damit kein `tenant_id` eingeschmuggelt werden kann.
3. **Die Größe wird vor dem Parser begrenzt.** 65.537 Bytes absichtlich ungültiges
   JSON ergeben **413**, nicht 400 — der Parser hat es nie gesehen.
4. **Freigabe braucht zwei verschiedene Menschen.** `workflow::decide()` zählt
   verschiedene Akteure; ein Curator mit zwei Zustimmungen ist eine Person. Analysten
   und KI-Rollen können nicht freigeben (Unit-Test).

---

## 5. Was ausdrücklich nicht funktioniert oder fehlt

| | |
|---|---|
| **Öffentlicher Feed** | nicht gebaut (Slice D). `approved` heißt „intern freigegeben", nichts wird veröffentlicht. |
| **Protection-Bundles** | nicht gebaut, keine Signatur, keine Verteilung. |
| **Enrollment-Endpunkt** | **fehlt weiterhin.** Geräte müssen über SQL angelegt werden (`insert_tenant_and_device`, `insert_enrollment`). Das ist die größte Lücke im Betriebsablauf. |
| **Admin-Zertifikate** | werden per SQL registriert, ohne Endpunkt und ohne Audit für die Registrierung. |
| **Consent-Version** | nicht monoton — der Client gibt sie vor; ein Rückschritt wird nicht abgelehnt. |
| **Widerruf laufender Anfragen** | Restfenster bis 30 s (Anfrage-Timeout); keine Verbindungs-Registry. |
| **CRL/OCSP** | nicht implementiert und nicht behauptet. |
| **Rate-Limits** | keine. Dedupe verhindert Dubletten, nicht Last. |
| **Paging** | Research-Liste fest auf 200, kein Cursor. |
| **`object_digest`** | wird gespeichert, aber nicht gegen den Fallinhalt geprüft. |
| **Deployment** | kein Container, kein Compose, kein Betrieb. |

---

## 6. Testlage — ehrlich

| Prüfung | Ergebnis |
|---|---|
| Crate-Tests | **67, 0 failed** (16 Unit + 1 Serve + 6 Enrollment + 3 HTTP + 3 Identität + 4 TLS + 6 Intake + 5 Consent + 5 Research + 18 Unit in Modulen) |
| Agent-Workspace | 85 Tests, unverändert grün |
| Clippy `-D warnings` | 0 |
| `cargo fmt --check` | sauber |
| OpenAPI 3.1.2 | valid |
| Rollen-Probe (SQL) | passed, inkl. drei Negativfälle |

**Was diese Zahlen nicht bedeuten:** `make check` deckt das Backend-Crate **nicht**
ab — es ist bewusst kein Workspace-Mitglied. Ohne `MB_OWNER_DATABASE_URL` melden die
Integrationstests `skipped` und gelten formal als bestanden. Ein grüner `cargo test`
ohne Datenbank beweist hier nichts.

Ein Prozess-Integrationstest der beiden Listener fehlt weiterhin.

---

## 7. Offene Risiken, gewichtet

1. **Kein unabhängiges Review.** Das ist das größte Risiko: fünf PRs
   sicherheitskritischer Code, alle von mir, keiner gegengelesen. Die Befunde, die zu
   Verbesserungen führten, kamen aus *deinen* Reviews.
2. **Kein Enrollment-Endpunkt.** Ohne ihn ist das System nicht in Betrieb zu nehmen,
   ohne dass jemand SQL schreibt — und dieser jemand braucht DB-Rechte, die im
   Betrieb niemand haben sollte.
3. **Kein zweiter Faktor für Betreiber.** Ein gestohlener Admin-Schlüssel ist ein
   gestohlener Admin.
4. **`summary` ist Freitext bis 2000 Zeichen.** Das bestätigte Schema erlaubt es; die
   Datenminimierung hängt an der Disziplin des Clients.
5. **Restfenster 30 s** bei Widerruf laufender Anfragen.
6. **Consent-Version nicht monoton** (siehe oben).

---

## 8. Meine Bitte

1. **Ordne ein unabhängiges Review an.** Fünf sicherheitskritische PRs ohne
   Gegenlesen sind zu viel für „wir haben Tests". Wenn kein Mensch verfügbar ist,
   wäre ein zweiter Agent mit klarem Auftrag (nur Angriff, keine Umsetzung) besser
   als nichts.
2. **Entscheide über den Enrollment-Endpunkt.** Er ist die größte betriebliche Lücke.
   Mein Vorschlag: eine Einladung, die ein Betreiber ausstellt (Admin-Zertifikat),
   Einlösung durch das Gerät mit Challenge/Proof, Finalisierung über die vorhandene
   `finalize_enrollment()`. Der Unterschied zu „SQL von Hand" ist, dass es dann ein
   Audit gibt.
3. **Entscheide die Consent-Version-Frage.** Darf der Client sie vorgeben oder
   bestimmt der Server `max(version)+1`? Ich habe es offen gelassen, weil es den
   Vertrag ändert.
4. **Sag, ob Slice D jetzt beginnen soll.** Der Vertrag dafür existiert
   (`/v1/intelligence/records`, Cursor-Pagination), aber ohne Veröffentlichungspfad
   gibt es nichts zu lesen — und der Auftrag sagt ausdrücklich: nicht eigenmächtig.

---

## 9. Was ich nicht behaupte

- Kein Produktivbetrieb, keine Produktionsfreigabe.
- Kein unabhängiges Review, weder menschlich noch durch einen zweiten Agenten.
- Keine Veröffentlichung von Intelligence.
- Keine CRL/OCSP-Prüfung.
- Kein „fertig" für Enrollment — es fehlt der Endpunkt.
