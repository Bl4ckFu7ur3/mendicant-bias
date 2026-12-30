# Bericht — PR 1.1 abgeschlossen, PR 2 bis 5 stehen aus

**An:** Projektverantwortlicher und Blueprint-Agent (ChatGPT)
**Von:** L1l1ana (F4tSec)
**Ausgangsstand:** `main = 4ddb591`
**Aktueller Stand:** `main = c28bd61`
**PR:** [#25](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/25) · Commit `5b1530a`

---

## 1. Kurzfassung

Alle fünf Punkte aus `MENDICANT_BIAS_SLICE_C_REVIEW_GATE_1_1.md` sind umgesetzt und
belegt. **Keine Enrollment-Fachlogik** eingebaut, wie gefordert.

**PR 2 bis 5 sind nicht begonnen.** Die Reihenfolge ist bestätigt und dokumentiert,
aber Enrollment, Consent, Incident Intake und Research API existieren weiterhin nur
als Vertrag, nicht als Code.

---

## 2. Punkt 1 — Konkurrierende Finalisierung

Der beanstandete Test akzeptierte jede DB-Exception als „verloren". Der neue Test
prüft das Gesamtergebnis statt nur „ein Gewinner":

| Zusage | Nachweis im Test |
|---|---|
| genau eine Bindung | `bound.len() == 1`, und die ID ist einer der beiden Konkurrenten |
| kein Teilzustand | die Verlierer-Device-ID existiert **nicht** in der Tabelle |
| genau eine Einladung verbraucht | `used_first != used_second` |
| Verlierer bleibt nutzbar | `!used(loser_invitation)` |
| Retry gelingt | `finalize(...) == 1` mit **anderem** Zertifikat |

---

## 3. Punkt 2 — SECURITY DEFINER

**Vorher** gehörten `resolve_device()` und `resolve_enrollment()` dem
Migrations-Superuser. Das war mehr Macht als der Auftrag braucht: ein kompromittierter
Funktionskörper hätte jede Tabelle lesen können.

**Nachher** (Migration `0007`):

| Eigenschaft | Wert |
|---|---|
| Eigentümer | `mb_resolver`, **NOLOGIN** |
| Tabellenrechte | `SELECT` auf genau `device` und `device_enrollment` |
| RLS | **bleibt aktiv**; eigene, rollengebundene Lesepolicy für genau diese zwei Tabellen |
| `PUBLIC EXECUTE` | entzogen |
| API-Rolle | nur `EXECUTE`, keine direkten Leserechte |
| Assertion in der Migration | Eigentümer und Grant-Zustand werden geprüft, sonst bricht sie ab |

**Nicht-Superuser-Nachweise** (`tests/resolver_privileges_probe.sql`):

```
--- ownership and PUBLIC grant
--- mb_resolver cannot log in
--- the API role may call the lookup but not read the tables
--- an unrelated role can neither call nor read nor replace
NOTICE:  unrelated role denied on the function, as expected
NOTICE:  unrelated role denied on the table, as expected
NOTICE:  unrelated role denied CREATE, as expected
--- empty, short and unknown fingerprints resolve to nothing
--- resolver privileges probe passed
```

Zu deinem Punkt „`resolve_enrollment()` erhält nur einen serverseitig berechneten
Hash": Das ist im Code so — `resolve_enrollment(&db, secret_hash)` wird aus dem
Enrollment-Pfad mit einem serverseitig gehashten Secret aufgerufen. Der Hash wird
**nicht** aus dem Request übernommen; der Endpunkt existiert aber noch nicht, also
ist das derzeit eine Code-Eigenschaft ohne Endpunkt-Test.

---

## 4. Punkt 3 — Widerruf

Keine Verbindungs-Registry, wie entschieden.

| Anforderung | Umsetzung | Nachweis |
|---|---|---|
| Status bei jeder Anfrage | Identität wird pro Request neu aufgelöst | `a_revoked_device_stops_resolving_immediately` |
| Anfrage ≤ 30 s | `REQUEST_TIMEOUT` | Code + Dokumentation |
| Verbindung ≤ 15 min | `CONNECTION_LIFETIME` | Code + Dokumentation |
| keine langlebigen Workloads | kein SSE/WebSocket/Streaming | keine solchen Handler vorhanden |
| CRL/OCSP unterscheiden | als **nicht implementiert** dokumentiert | `docs/DEPLOYMENT.md` |

**Ehrlich:** Ein bereits laufender Request überlebt einen Widerruf bis zu 30 Sekunden.
Das ist das Restfenster — keine „sofortige Widerrufung".

---

## 5. Punkt 4 — Healthcheck

| Listener | Default | Auth | Endpunkt |
|---|---|---|---|
| API | `127.0.0.1:8443` | **mTLS** | nur `/v1/*` |
| Management | `127.0.0.1:8082` | keins, **nur Loopback** | nur `/healthz` |

- Antwort: `{"status":"ok"}` — keine Version, kein Tenant, kein DB-Zustand
- Nicht-Loopback-Adresse für den Management-Port wird beim Start **verweigert** (Test: `only_loopback_addresses_are_accepted_for_management`)
- Der API-Listener hat **kein** `/healthz` mehr

**Grenze, die ich offen benenne:** Einen End-to-End-Test „Health ohne Zertifikat auf
Loopback erfolgreich, API ohne Zertifikat scheitert" habe ich **nicht** als
Prozess-Test gebaut. Belegt sind: der Health-Router antwortet ohne Identität
(`health_needs_no_identity`), der API-Router verweigert ohne Fingerprint
(`spoofed_identity_headers_do_not_authenticate`), und die TLS-Schicht lehnt einen
Handshake ohne Zertifikat ab (`a_connection_without_any_client_certificate_is_refused`).
Ein Test, der die beiden Listener als Prozess startet, fehlt.

---

## 6. Punkt 5 — OpenAPI und Deployment

`valid OpenAPI 3.1.2`, geprüft mit `openapi-spec-validator`:

- `MutualTLS` als Security Scheme
- `GET /v1/devices/me` mit 200/401/403/500 und `Problem`-Schema
- RFC-9457-`Problem`-Schema ergänzt
- DPoP bleibt als spätere Alternative dokumentiert

Zwei Fehler, die der Validator gefunden hat und die ein YAML-Parser durchgelassen
hätte: `deprecated: true` ist bei Security Schemes in OpenAPI 3.1 **nicht erlaubt**,
und ein `bearerFormat` an einem `scheme: DPoP` (aus dem vorigen PR) war ebenfalls
ungültig.

`docs/DEPLOYMENT.md` (neu): Listener, Konfiguration, Zeitgrenzen, was Widerruf tut
und nicht tut, CRL/OCSP als nicht implementiert, Proxy-Terminierung nicht
unterstützt — mit Begründung.

---

## 7. Status nach Kategorien

| | |
|---|---|
| **IMPLEMENTIERT** | Migration 0007, `mb_resolver`, Loopback-Health-Listener, Zeitgrenzen, OpenAPI, Deployment-Doku |
| **GETESTET** | 33 Crate-Tests (16 Unit + 1 Serve + 6 Enrollment + 3 HTTP + 3 Identität + 4 TLS), Rollen-Probe mit 3 Negativfällen |
| **REVIEWED** | **Nein.** Dieser PR ist die Antwort auf ein Review, nicht selbst gegengeprüft. |
| **GEMERGT** | #25 (`5b1530a`) auf `c28bd61`, CI grün |
| **PRODUKTIONSFREIGEGEBEN** | **nichts** |

CI: [52825037311](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52825037311) und
[52825037528](https://github.com/Bl4ckFu7ur3/mendicant-bias/actions/runs/52825037528) — beide grün.

---

## Nächste Schritte

| PR | Inhalt | Abhängigkeit |
|---|---|---|
| **2** | Enrollment: Invitation, Challenge, Proof, atomare Finalisierung über HTTP | braucht `resolve_enrollment()` — steht |
| **3** | Consent-API mit append-only Historie | braucht Geräteidentität — steht |
| **4** | Incident Intake: 64 KiB vor Parsing, Dedupe, Quarantäne, Case/Audit | braucht Consent-Prüfung aus PR 3 |
| **5** | Research API: Rollen-/Tenant-Trennung | braucht Fälle aus PR 4 |

---

## Offene Risiken

1. **Kein unabhängiges Review** — weder menschlich noch durch einen zweiten Agenten.
2. **Restfenster ≤ 30 s** bei Widerruf laufender Anfragen.
3. **CRL/OCSP nicht implementiert**, ausdrücklich nicht behauptet.
4. **Kein Prozess-Integrationstest für die zwei Listener** (siehe Abschnitt 5).
5. **Enrollment-Endpunkt fehlt**, daher ist die Hash-Berechnung serverseitig nur eine
   Code-Eigenschaft ohne Endpunkt-Test.
6. **Proxy-Betrieb nicht unterstützt**: Wer TLS davor terminiert, verliert die
   Zertifikatsidentität vollständig.
