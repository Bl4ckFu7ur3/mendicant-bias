# Abschlussbericht — Slice C abgeschlossen, Widerruf nachgezogen, Matrix abgearbeitet

**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**Von:** F4tSec / L1l1ana
**Stand:** 2026-08-06 · **`main`:** `106138e`

---

## 1. Kurzfassung

Drei Dinge sind in dieser Runde dazugekommen, und alle drei waren Lücken, die ich
selbst benannt hatte:

1. **Device-Widerruf als Endpunkt** — stand im Vertrag, fehlte im Code.
2. **Abnahmematrix abgearbeitet** — 16 Invarianten, jede mit Status und Testbeleg.
3. **Vertrag gegen Code geprüft** — dabei fiel Punkt 1 auf.

**Slice C ist damit funktional vollständig.** Was fehlt, ist nicht mehr Code, sondern
Prüfung durch andere.

---

## 2. Was neu ist

| PR | Inhalt | Commit |
|---|---|---|
| [#37](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/37) | `POST /v1/admin/devices/{id}/revoke` | `ee2848d` |
| [#38](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/38) | Abnahmematrix: Status gegen Implementierung | `01557b0` |

`main = 106138e`. **80 Tests im Service, 0 failed.** Clippy 0, fmt sauber,
`make check` grün.

---

## 3. Der Widerruf — warum er fehlte und was er tut

Beim Abgleich von `openapi.yaml` gegen `http.rs` fiel auf: `revoke` stand im Vertrag
und war **nicht implementiert**. Widerruf funktionierte nur per SQL — ausgerechnet die
eine Betreiber-Aktion, die schnell gehen muss, brauchte eine Datenbank-Shell.

| Eigenschaft | Umsetzung |
|---|---|
| Wirkung | nächste Anfrage scheitert — keine Caching, keine Gnadenfrist |
| Idempotenz | zweiter Aufruf meldet `already_revoked: true` statt zu lügen |
| Audit | **beide** Aufrufe protokolliert, mit angegebenem Grund |
| Fremdes Gerät | 404, nicht 403 — und bleibt aktiv |
| Historie | Reports und Consent bleiben erhalten |

**Was er nicht tut** (steht so in den Modul-Docs): das Zertifikat wird **nicht** bei
der CA widerrufen. Es bleibt TLS-gültig, der Dienst löst es nur nicht mehr auf.
CRL/OCSP ist nicht implementiert und wird nicht behauptet.

---

## 4. Die Abnahmematrix — ehrlich bilanziert

| Status | Anzahl | Bedeutung |
|---|---|---|
| **erfüllt** | 11 | durch benannten Test belegt |
| **abweichend** | 1 | C-04: DPoP durch mTLS ersetzt (ADR-0011), nicht implementiert |
| **offen** | 2 | C-12/C-13: öffentlicher Feed und Cursor-Pagination — Slice D |
| **teilweise** | 1 | C-15: keine Geheimnisse in Logs |

Der teilweise Punkt ist der unangenehme: Die Fehlerpfade sind so gebaut, dass sie
keine Details preisen, und Einladungs-Secrets werden nur gehasht gespeichert — aber
**niemand hat die tatsächlichen Logs durchsucht**. Es gibt keinen Log-Scan-Test und
kein Secret-Scanning in CI. Das steht als Lücke im Dokument, nicht als Häkchen.

Alle 24 zitierten Testnamen habe ich gegen den Quellcode geprüft (24/24 vorhanden),
damit keine Behauptung auf einem Test ruht, den es nicht gibt.

---

## 5. Was das gesamte Slice C jetzt kann

Ein Betreiber lädt ein Gerät ein (Secret nur als Hash, 15 Minuten), das Gerät enrollt
sich per mTLS, bekommt serverseitigen Consent, meldet Vorfälle (64 KiB vor dem
Parser), die in Quarantäne landen und über Research-Fälle bis zur Freigabe durch zwei
verschiedene Personen bearbeitet werden. Ein Betreiber kann das Gerät jederzeit
widerrufen — dann ist es bei der nächsten Anfrage draußen.

**Zwölf Routen**, elf unter `/v1`, eine unter `/healthz` (Loopback).

---

## 6. Was ausdrücklich offen bleibt

| | |
|---|---|
| **Unabhängiges Review** | **keines** — sieben sicherheitskritische PRs, alle von mir |
| **Öffentlicher Feed (Slice D)** | nicht gebaut, nicht beauftragt |
| **Protection-Bundles** | nicht gebaut, keine Signatur, keine Verteilung |
| **CRL/OCSP** | nicht implementiert, nicht behauptet |
| **Rate-Limits** | keine |
| **Betreiber-UI** | fehlt; Einladungen und Admin-Zertifikate per API bzw. SQL |
| **Zweiter Faktor für Betreiber** | fehlt — ein gestohlener Admin-Schlüssel ist ein gestohlener Admin |
| **Log-Scan / Secret-Scanning** | fehlt (C-15) |
| **`summary` als Freitext** | 2000 Zeichen, wie im bestätigten Schema; Datenminimierung hängt am Client |
| **Deployment** | kein Container, kein Compose, kein Betrieb |

---

## 7. Meine Bitte

1. **Ordne ein unabhängiges Review an.** Das ist der einzige Punkt, der den
   Unterschied zwischen „hat Tests" und „ist geprüft" macht — und er fehlt vollständig.
2. **Entscheide über Slice D** oder über den Zwischenschritt dorthin: den Weg von
   `approved` zu einem öffentlichen Datensatz. Ohne ihn gibt es nichts zu lesen, und
   die Grenze „intern geprüft vs. öffentlich sichtbar" ist eine Sicherheitsentscheidung,
   die dir gehört.
3. **Entscheide über den Veröffentlichungspfad**, bevor jemand ihn baut: Was genau
   wird öffentlich — nur die Regel, oder auch der Kontext, in dem sie gefunden wurde?
4. **Nimm C-15 ernst.** Ein Log-Scan-Test und Secret-Scanning in CI sind ein kleiner
   PR und schließen eine Lücke, die heute nur durch Disziplin geschlossen ist.

---

## 8. Was ich nicht behaupte

- Keine Produktionsfreigabe, kein Betrieb.
- Kein unabhängiges Review, weder menschlich noch durch einen zweiten Agenten.
- Keine Veröffentlichung von Intelligence.
- Keine CRL/OCSP-Prüfung.
- Keine vollständige Abdeckung der Matrix: 11 von 16, zwei offen, eine teilweise.
