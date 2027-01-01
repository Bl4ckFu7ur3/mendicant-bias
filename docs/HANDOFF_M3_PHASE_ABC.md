# Abschlussbericht — Stabilisierung und Übergang zu M3

**Von:** F4tSec / L1l1ana · **Datum:** 2027-01-01
**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**`main`:** `902b777` · offene PRs: keine

---

## 1. Phase A — Unabhängiger Review der acht PRs

**Reviewer:** eigenständiger Agent, eigener Kontext, read-only Checkout (`/tmp/rev8`,
`16c2185`). 31 Werkzeugaufrufe, 321 s. Er hat `cargo test --lib` ausgeführt (66/66 grün) und
kein PostgreSQL gehabt — alle SQL-Laufzeitaussagen sind als abgeleitet gekennzeichnet.

**Urteil:** 2 blockierende (hoch), 8 mittel, 9 niedrig.

### Blockierend und behoben (PR #62, `69e5fef`)

| # | Befund | Status |
|---|---|---|
| **H-1** | Eine neu veröffentlichte Consent-Fassung änderte nichts: der Intake verglich die übermittelte Version mit der **eigenen Zeile des Geräts**, nicht mit der neuesten veröffentlichten Fassung. Die Invariante „Consent ist an die veröffentlichte Fassung gebunden" galt nur pro Zeile. | **behoben** — `consent_is_current()` prüft zusätzlich `version >= max(published)` |
| **H-2** | **Widerruf war über das Produkt unmöglich.** `set_consent` verlangte eine höhere, veröffentlichte Version; keine Service-Rolle darf in `consent_document` schreiben. Ein Widerruf brauchte einen Superuser. **Mein eigener E2E-Test hat das verdeckt**, weil er v2 per `psql` als postgres einfügte. | **behoben** — Widerruf braucht keinen neuen Text mehr |

Beide Fixes sind durch Migration `0019` umgesetzt. Der E2E-Test widerruft jetzt **ohne**
Veröffentlichung und **ohne** Superuser; er schlägt fehl, wenn H-2 zurückkommt.

### Mittel und niedrig — dispositioniert

| # | Befund | Disposition |
|---|---|---|
| H-1/M-7 | Consent-Digests sind an keinen prüfbaren Text gebunden; `docs/CONSENT.md` existiert nicht; `consent_document` ist nicht unveränderlich | **offen** — braucht einen Entscheid: Wo liegt der Text, wie wird er unveränderlich? |
| M-1 | `mb_public_read` liest den ganzen Feed-Rohtisch; keine RLS auf `public_intel.intelligence_record`; `approved`-Filter nur im Service | **offen** — der naheliegende Least-Privilege-Schritt (Listener auf `mb_public_read`) würde Drafts lesen |
| M-2 | Rate-Limit-Tabelle ohne Ablauf: 10 000 Peer-Adressen ⇒ Totalausfall für alle neuen Aufrufer bis Neustart | **offen** — akut beim öffentlichen Listener |
| M-3 | Öffentlicher Listener ohne Zeit- und Verbindungsgrenzen (mTLS-Pfad hat 15 min / 30 s) | **offen** |
| M-4 | Feed-Limiter hinter einem Proxy kehrt seine Wirkung um (alle teilen einen Bucket) | **offen** — in `DEPLOYMENT.md` nicht erwähnt |
| M-5 | CRL wird gegen das *erste* Zertifikat des Bundles geprüft, nicht gegen den tatsächlichen Aussteller | **offen** — relevant bei CA-Rotation |
| M-6 | „Zwei verschiedene Curatoren" heißt real „zwei verschiedene Zertifikate"; eine Person mit zwei Zertifikaten erfüllt es allein | **offen** — Designfrage |
| M-8 | `set_consent` ist nicht der einzige Schreibweg; direkte `UPDATE`s umgehen Monotonie und Audit | **offen** — Grants aus 0011 |
| N-5 | Nach erfolgreichem Laden wird `nextUpdate` nie wieder geprüft — ein Dienst läuft beliebig lange über die CRL-Gültigkeit hinaus | **offen**, sicherheitsnah |
| N-1…N-4, N-6…N-9 | Intake-Limiter nach Identitätsauflösung; `publish_from_case` rennanfällig; 409 verschweigt den Grund; CRL-Reload bei `cp -p`; `mb_curator` kann Feed-Einträge ändern; Feed-Routen am mTLS-Port ohne Limiter; `query`-Fehler ohne problem+json; `check_service.sh` prüft Testnamen | **offen, dokumentiert** |

**Ohne Befund:** Enrollment-Domänentrennung (byte-identisch, `verify_strict`, Replay), der
CRL-Handshake-Einbau, die Feed-Sichtbarkeit im Service, der öffentliche Listener (Routen,
TLS, Wildcard, kein Informationsleck) und die Rollen/PUBLIC-Grants der neuen Funktionen.

**Nicht prüfbar:** Fresh Install und Upgrade (kein PostgreSQL), Session-Resumption — ob
rustls bei Ticket-Wiederverwendung `verify_client_cert` erneut aufruft, ist **ungeprüft**
und könnte bedeuten, dass eine gesperrte Seriennummer bis zum Ticket-Ablauf (12 h) weiter
nutzbar ist. Das ist der wichtigste offene Prüfpunkt.

---

## 2. Phase B — End-to-End

`tests/e2e/client_backend.sh`: laufender Server, echte CA, echte Zertifikate, das
Agent-Binary, curl. **Alle zehn Schritte bestanden.**

| # | Schritt | Ergebnis |
|---|---|---|
| 1 | Einladung (Admin-Zertifikat) | OK |
| 2 | Client-Schlüssel lokal, `0600`, zweites `init` verweigert | OK |
| 3 | Claim mit Public Key | OK — `challenge_pending` |
| 4 | Challenge signiert, Complete | OK — `consent_required` |
| 5 | mTLS | OK — ohne Zertifikat keine Antwort |
| 6 | `GET /v1/devices/me` | OK — 200 |
| 7 | Consent ausdrücklich erteilt | OK |
| 8 | Consent widerrufen (**ohne** neuen Text, **ohne** Superuser) | OK |
| 9 | Telemetrie nach Widerruf | OK — 403 |
| 10 | Gerät widerrufen, nächster Aufruf | OK — 403, DB-Status `revoked` |

**Drei Dinge fand der Test beim Bauen**, zwei waren meine Fehler:
1. Consent v2 wurde abgelehnt, weil nicht veröffentlicht — die Regel aus `0017` wirkt.
2. Mein Incident-Body war nicht schema-konform (400 statt 403) — `deny_unknown_fields`.
3. **Der Widerruf war ein Fehlalarm:** `curl` ohne `-f` endet bei 415 mit Exit 0, der
   Revoke scheiterte still, das Gerät blieb aktiv. Der Test prüft jetzt Statuscode **und**
   DB-Status.

CI: Der E2E-Test läuft **nicht** in CI (braucht PostgreSQL und einen Port). Er ist der
manuelle Ende-zu-Ende-Beleg.

---

## 3. Phase C — M3-Spezifikation

`docs/M3_SPEC.md`, alle neun geforderten Abschnitte: Datenmodell, API, Event-Lifecycle,
Rollen, Deduplizierung, Audit-Trail, KI-Agenten-Grenzen, Teststrategie, zehn
Abnahmekriterien (A1–A10). **Keine M3-Implementierung.**

Drei Punkte, die vor dem Code eine Antwort brauchen:

1. **Wer darf Triage anfordern?** Nur Analyst, oder automatisch bei Priorität ≥ 80?
2. **Retention der Rohdaten** — die Triage braucht sie länger als der Feed sie je sieht.
3. **Darf ein Gerät seine Meldung nachträglich ergänzen?** Ich sage nein.

---

## 4. Zahlen

| Prüfung | Ergebnis |
|---|---|
| Service-Tests (mit DB) | **142, 0 failed** |
| Agent-Tests | 108, 0 failed |
| E2E | **10/10 Schritte** |
| Clippy · fmt | 0 · sauber (beide Crates) |
| Migrationen | `0001`–`0019`, Fresh Install bestanden |
| CI | alle Workflows grün |

---

## 5. Offene Risiken

1. **Session-Resumption und CRL ungeprüft** — potenziell 12 Stunden Verzug bei einer Sperrung.
2. **Rate-Limit-Erschöpfung** — 10 000 Peer-Adressen legen den öffentlichen Feed dauerhaft
   lahm, bis zum Neustart.
3. **`mb_public_read` liest alles** — der Least-Privilege-Schritt, den man gehen möchte,
   legt Drafts offen.
4. **Consent-Texte sind nicht prüfbar** — `docs/CONSENT.md` fehlt, Digests sind nicht
   unveränderlich.
5. **Kein Deployment, keine Produktionsfreigabe.** Der E2E lief auf `127.0.0.1` mit
   Wegwerf-Zertifikaten und ist abgebaut.

---

## 6. Bitte

1. **Session-Resumption prüfen** — soll ich es nachstellen (Ticket-Cache, Widerruf, erneuter
   Handshake), oder kommt die Vorgabe von dir?
2. **Consent-Texte:** Wo sollen sie liegen, und soll `consent_document` unveränderlich
   werden (Trigger + `REVOKE UPDATE`)? Das entscheidet, ob M-7 ein M3-Thema oder ein
   `0016`-Nachtrag wird.
3. **Priorität der mittleren Befunde:** M-2 (Limiter-Erschöpfung) und M-1 (`mb_public_read`)
   halte ich für die dringendsten — einverstanden, oder soll ich anders ordnen?
