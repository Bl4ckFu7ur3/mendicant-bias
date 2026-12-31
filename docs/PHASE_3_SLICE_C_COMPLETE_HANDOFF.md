# Abschlussbericht — Slice C vollständig (Enrollment nachgezogen)

**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**Von:** F4tSec / L1l1ana
**Stand:** 2026-08-06
**`main`:** `4b9fa80`

---

## 1. Kurzfassung

**Alle fünf PRs der Slice-C-Reihe sind umgesetzt und gemergt**, einschließlich des
Enrollment-Endpunkts, der in meinem vorigen Bericht noch als größte Lücke stand.

Was Slice C jetzt kann: Ein Betreiber lädt ein Gerät ein, das Gerät enrollt sich per
mTLS, erhält Consent, meldet Vorfälle, die in Quarantäne landen und über Research-Fälle
bis zur Freigabe durch zwei Personen bearbeitet werden können.

Was es weiterhin **nicht** ist: Ein Produkt. Keine Veröffentlichung, kein Deployment,
kein unabhängiges Review, keine Produktionsfreigabe.

---

## 2. Die PRs dieser Runde

| PR | Inhalt | Commit | Status |
|---|---|---|---|
| [#25](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/25) | Review 1.1: Resolver-Härtung, Zeitgrenzen, Health-Listener | `5b1530a` | gemergt |
| [#27](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/27) | Incident Intake | `58ea2c3` | gemergt |
| [#29](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/29) | Consent-API | `ef17474` | gemergt |
| [#31](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/31) | Research-API | `ba62567` | gemergt |
| [#34](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/34) | **Enrollment** | `8381605` | gemergt |

`main = 4b9fa80`. Kein `target/` im Repo, keine Force-Pushes, keine History-Rewrites.

---

## 3. Die elf API-Endpunkte (plus Health auf Loopback)

| Endpunkt | Methode | Identität |
|---|---|---|
| `/healthz` | GET | keine — nur Loopback `127.0.0.1:8082` |
| `/v1/devices/me` | GET | Geräte-Zertifikat |
| `/v1/devices/me/consents` | GET | Geräte-Zertifikat |
| `/v1/incidents` | POST | Geräte-Zertifikat |
| `/v1/admin/devices/{device_id}/consents/{category}` | PUT | Betreiber-Zertifikat |
| `/v1/device-enrollments` | POST | Betreiber-Zertifikat |
| `/v1/device-enrollments/claim` | POST | CA-valides Zertifikat (noch nicht registriert) |
| `/v1/device-enrollments/complete` | POST | CA-valides Zertifikat (noch nicht registriert) |
| `/v1/research/cases` | GET | Betreiber-Zertifikat |
| `/v1/research/cases/{case_id}` | GET | Betreiber-Zertifikat |
| `/v1/research/cases/{case_id}/transitions` | POST | Betreiber-Zertifikat |
| `/v1/research/cases/{case_id}/approvals` | POST | Betreiber-Zertifikat |

Gezählt aus dem Code (`http.rs`), nicht aus dem Vertrag: **11 Routen unter `/v1`,
eine unter `/healthz`**.

### Der Enrollment-Ablauf im Detail

1. **Einladung** — Betreiber erzeugt ein Einmal-Secret (15 Minuten gültig). Gespeichert
   wird **nur der SHA-256-Hash**; das Secret wird genau einmal zurückgegeben.
2. **Claim** — Gerät mit CA-validem Zertifikat löst das Secret gegen eine Nonce ein
   (max. 5 Versuche).
3. **Complete** — Secret + Nonce; der Fingerprint des im TLS-Handshake verifizierten
   Zertifikats wird an ein neues Gerät gebunden.

**Key-Possession ist der TLS-Handshake, nicht eine Signatur im Body.** Wer diese
Endpunkte erreicht, hat bereits bewiesen, dass er den Private Key zum Zertifikat hält.
Der Challenge bindet Claim und Complete aneinander — er ist kein zweiter Faktor, und das
steht so in der Migration und den Modul-Docs.

---

## 4. Testlage

| Prüfung | Ergebnis |
|---|---|
| Service-Crate | **76 Tests, 0 failed** |
| Agent-Workspace (`make check`) | 85 Tests, Clippy, Release, Schemas, OpenAPI 3.1.2 |
| Clippy `-D warnings` | 0 Befunde |
| `cargo fmt --check` | sauber |

Die 76 Tests liefen gegen eine **komplett neu aufgebaute** PostgreSQL-Instanz: Das
Datenverzeichnis in `/tmp` war während der Arbeit verschwunden, also wurde `initdb`
erneut ausgeführt und alle Migrationen von `0001` bis `0010` frisch angewendet. Das ist
nebenbei der beste Integrationstest, den man haben kann — er hat gezeigt, dass die
Migrationskette vollständig aus dem Nichts aufbaubar ist.

---

## 5. Was ausdrücklich nicht funktioniert oder fehlt

| | |
|---|---|
| **Öffentlicher Feed** | nicht gebaut (Slice D) |
| **Protection-Bundles** | nicht gebaut, keine Signatur, keine Verteilung |
| **CRL/OCSP** | nicht implementiert — Widerruf wirkt beim nächsten Request, nicht im Handshake |
| **Betreiber-UI** | fehlt; Einladungen und Admin-Zertifikate werden per API bzw. SQL verwaltet |
| **Consent-Version** | nicht monoton (Client gibt sie vor) |
| **Rate-Limits** | keine, außer 5 Versuche pro Einladung |
| **Paging** | Research-Liste fest auf 200, kein Cursor |
| **Widerruf laufender Anfragen** | Restfenster bis 30 s |
| **Deployment** | kein Container, kein Compose, kein Betrieb |
| **Unabhängiges Review** | **keines** |

---

## 6. Offene Risiken, gewichtet

1. **Kein unabhängiges Review.** Sechs sicherheitskritische PRs, alle von mir, keiner
   gegengelesen. Das bleibt das größte Risiko.
2. **Kein zweiter Faktor für Betreiber.** Ein gestohlener Admin-Schlüssel ist ein
   gestohlener Admin.
3. **Kein Rate-Limit.** Dedupe und Attempt-Limits verhindern Missbrauch nur begrenzt.
4. **`summary` ist Freitext bis 2000 Zeichen** — Datenminimierung hängt am Client.
5. **Kein Enrollment-Widerruf.** Ein ausgestelltes, aber nie eingelöstes Secret bleibt
   bis zum Ablauf gültig; es gibt keinen Endpunkt, der es zurückzieht.

---

## 7. Was ich behaupte und was nicht

**Belegt:** Identität ausschließlich aus dem verifizierten Zertifikat (Spoofing-Tests),
Tenant nie aus dem Request, 64 KiB vor dem Parser (413 statt 400 bei ungültigem JSON),
Freigabe nur durch zwei verschiedene Curators, Enrollment einmalig und nicht
wiederholbar, RLS als Nicht-Superuser getestet, Resolver-Rechte mit drei
Negativ-Rollen geprüft.

**Nicht behauptet:** Produktionsreife, Sicherheit im Betrieb, vollständige
Bedrohungsabdeckung, menschliche Prüfung.

---

## 8. Nächster sinnvoller Schritt

Slice D (öffentlicher Feed) ist der einzige verbleibende Block aus dem ursprünglichen
Plan — aber **ohne Veröffentlichungspfad gibt es nichts zu lesen**: `approved` heißt
intern freigegeben, nichts wird nach `public_intel` geschrieben.

Bevor Slice D Sinn ergibt, fehlt ein Schritt dazwischen: der Weg von `approved` zu einem
öffentlichen Datensatz, mit den im Vertrag definierten DTOs und ohne Tenant- oder
Device-Bezug. Das ist ein eigener PR, und er braucht eine Entscheidung von dir, weil er
die Grenze zwischen „intern geprüft" und „öffentlich sichtbar" zieht.
