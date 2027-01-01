# Handoff — Phase A/B/C abgeschlossen

**Von:** F4tSec / L1l1ana · **Datum:** 2027-01-02
**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**`main` = `8839004`** · offene PRs: keine · CI grün

---

## 1. Was in diesem Auftrag gefordert war

Drei Phasen: **A** ein unabhängiger Review der acht PRs #52–#59, **B** ein echter
End-to-End-Test zwischen Linux-Client und laufendem Backend, **C** eine verbindliche
M3-Spezifikation für Incident Intake & Triage. Am Ende ein Bericht.

Alle drei sind geliefert. Phase A hat **19 Befunde** ergeben; **alle 19 sind geschlossen**.

---

## 2. Phase A — Review

**Reviewer:** eigenständiger Agent, eigener Kontext, read-only Checkout. 31 Werkzeugaufrufe,
321 Sekunden. Er hat `cargo test --lib` ausgeführt (66/66) und hatte kein PostgreSQL — alle
SQL-Laufzeitaussagen sind in seinem Bericht als abgeleitet gekennzeichnet.

**Urteil:** 2 blockierend (hoch), 8 mittel, 9 niedrig.

### Die zwei blockierenden

**H-1 — eine neu veröffentlichte Consent-Fassung änderte nichts.** Der Intake verglich den
übermittelten Wert mit der *eigenen Zeile des Geräts*, nicht mit der neuesten veröffentlichten
Fassung. Ein Gerät, das v1 zugestimmt hatte, meldete unter v1 weiter — der Betreiber hätte jedes
Gerät einzeln nachziehen müssen. Genau der Aufwand, den die Migration abzuschaffen behauptete.

**H-2 — Zustimmung war nicht widerrufbar.** `set_consent` verlangte eine *höhere, veröffentlichte*
Version, und keine Service-Rolle darf Consent-Texte anlegen. Ein Widerruf brauchte einen
Superuser. **Mein eigener E2E-Test hatte das verdeckt**, weil er v2 per `psql` als `postgres`
einfügte und dann widerrief — von außerhalb der API.

### Die mittleren, alle geschlossen

| # | Befund | Was jetzt gilt |
|---|---|---|
| M-1 | `mb_public_read` konnte den ganzen Feed-Rohtisch lesen | SELECT- und INSERT-Policy `approved`-only unter FORCE RLS; ein ungeprüfter Datensatz existiert für keinen Aufrufer |
| M-2 | Rate-Limit-Tabelle ohne Ablauf: 10 000 Peer-Adressen = Totalausfall bis Neustart | Volle Tabelle wird von vollständig nachgefüllten Buckets befreit |
| M-3 | Öffentlicher Listener ohne Zeit- und Verbindungsgrenzen | 256 Verbindungen, 10 s Handshake, 15 min Lebensdauer — live belegt: ein stummer Socket wird nach **10,0 s** geschlossen |
| M-4 | Feed-Limiter hinter Proxy kehrt seine Wirkung um | Bewusst so (X-Forwarded-For ist fälschbar), jetzt in `DEPLOYMENT.md` benannt |
| M-5 | CRL gegen das *erste* CA-Zertifikat geprüft statt gegen den Aussteller | Aussteller wird unter den CAs des Bundles gefunden |
| M-6 | „Zwei Curatoren" hieß „zwei Zertifikate" | `admin_certificate.person_id`; gezählt werden Personen, nicht Zertifikate |
| M-7 | Consent-Texte frei editierbar, Digest umschreibbar | Trigger verweigert UPDATE/DELETE; neue Fassung heißt neue Version |
| M-8 | Direkte `INSERT`/`UPDATE` auf `consent` umging `set_consent` | `set_consent` ist SECURITY DEFINER, die Service-Rollen halten nur EXECUTE |

### Die niedrigen

N-1 (Drossel lief nach der Identitätsauflösung), N-2 (`publish_from_case` rennanfällig →
Unique-Constraint), N-3 (alle Consent-Fehler derselbe 409), N-4 (CRL-Reload übersprang
`cp -p`-Dateien), N-5 (`nextUpdate` wurde nie wieder geprüft), N-6 (Feed-Inhalt in-place
änderbar → Trigger), N-7 (Feed am mTLS-Port ohne Limiter), N-8 (`limit`-Fehler als Klartext
statt `problem+json`), N-9 (`check_service.sh` griff Test**namen** statt Ergebnisse).

---

## 3. Phase B — End-to-End

`tests/e2e/client_backend.sh`: laufender Server, echte CA, echte Zertifikate, das Agent-Binary,
curl. **Zehn Schritte, alle bestanden.**

| # | Schritt |
|---|---|
| 1 | Einladung durch den Betreiber |
| 2 | Client erzeugt seinen Schlüssel lokal (`0600`, zweites `init` verweigert) |
| 3 | Claim mit Public Key |
| 4 | Challenge signiert, Complete |
| 5 | mTLS — ohne Zertifikat keine Antwort |
| 6 | `GET /v1/devices/me` |
| 7 | Consent ausdrücklich erteilt |
| 8 | Consent widerrufen — **ohne** neuen Text, **ohne** Superuser |
| 9 | Telemetrie nach Widerruf → 403 |
| 10 | Gerät widerrufen → nächster Aufruf 403, DB-Status `revoked` |

Der Test läuft **nicht in CI** — er braucht PostgreSQL und einen Port. Er ist der manuelle
Ende-zu-Ende-Beleg.

---

## 4. Phase C — M3-Spezifikation

`docs/M3_SPEC.md`, alle neun geforderten Abschnitte: Datenmodell, API, Event-Lifecycle, Rollen,
Deduplizierung, Audit-Trail, KI-Agenten-Grenzen, Teststrategie, zehn Abnahmekriterien.

**Keine M3-Implementierung** — wie gefordert.

Drei Punkte brauchen vor dem Code eine Antwort: Wer darf Triage anfordern (nur Analyst oder
automatisch ab Priorität ≥ 80)? Wie lange bleiben Rohdaten? Darf ein Gerät seine Meldung
nachträglich ergänzen?

---

## 5. Sieben Fehler, die erst das Bauen der Fixes zutage brachte

Das ist der Teil, den ich hervorheben würde: Keiner davon stand im Review, und mehrere waren
gravierender als die Befunde, die ich zu beheben versuchte.

1. **`publish_from_case` konnte nie veröffentlichen.** Es verlangte `state = 'published'` — ein
   Wert, den der CHECK-Constraint nicht erlaubt (Endzustand ist `approved`) — und las
   `rc.subject`, eine Spalte, die es nicht gibt. **Unbemerkt, weil jeder Test rund um die
   Veröffentlichung eine Ablehnung prüfte.** Ein Test, der nur prüft, dass etwas nicht geht,
   kann eine korrekte Ablehnung nicht von einer kaputten Funktion unterscheiden.
2. **Der Enrollment-Verlierer verlor seine Einladung.** `finalize_...` verbraucht erst die
   Einladung, dann fügt es ein. In PL/pgSQL ist ein EXCEPTION-Block eine Subtransaktion: der
   INSERT wird zurückgerollt, das `used_at` bleibt. Ein Gerät, das ein Rennen verliert, ist aus
   seiner eigenen Einladung ausgesperrt.
3. **`public_intel` gehörte einem Superuser.** Migration 0011 hat `tenant_data` und `audit`
   umgestellt, `public_intel` ausgelassen — ausgerechnet das Schema, das ins Internet zeigt.
4. **Der Consent-Widerruf war strukturell unmöglich.** Nicht nur der Code: Es gab keinen Weg,
   eine neue Consent-Version anzulegen, die ein Widerruf gebraucht hätte.
5. **Der Feed-Vertrag beschrieb einen anderen Dienst.** `security: DPoP`, ein `status`-Parameter,
   den der Code ignoriert — hätte jemand ihn wörtlich implementiert, hätte jeder anonyme Aufrufer
   widerrufene und in-Review-Datensätze über einen öffentlichen Endpunkt aufzählen können.
6. **`consent_document` fehlte `mb_owner`** — die Wurzel von drei `42501`, die mich M-8, den
   Widerruf und M-6 je einmal zurücknehmen ließ.
7. **Der Widerruf scheiterte an der SELECT-Policy, nicht an der UPDATE-Policy.** Unter RLS muss
   ein UPDATE auch die Lesepolicy für die *neue* Zeile erfüllen. Die Fehlermeldung sagt „new row
   violates row-level security policy" und schickt einen an die falsche Stelle — das hat einen
   Tag gekostet.

---

## 6. Zahlen

| Prüfung | Ergebnis |
|---|---|
| Service-Tests | **151, 0 failed** |
| Agent-Tests | 108, 0 failed |
| Migrationen | `0001`–`0031`, Fresh Install und Upgrade (16→31) |
| `make check` | passed, 200+ Dateien Secret-Scan |
| `make check-all` | grün, inkl. drei SQL-Probes |
| Clippy · fmt | 0 · sauber (beide Crates) |
| CI | grün, keine offenen PRs |

Zwölf PRs in diesem Abschnitt: #68–#79.

---

## 7. Nicht freigegeben — und warum

**Kein Deployment, keine Produktionsfreigabe.** Der Live-Test des öffentlichen Listeners lief auf
`127.0.0.1` mit Wegwerf-Zertifikaten und wurde abgebaut.

**Kein zweiter Review dieser zwölf PRs.** Der Review deckte den Stand bis `60fb855` ab. Alles
danach — die Consent-Fixes, die Rechte-Korrekturen, der Widerruf — hat **niemand außer mir**
geprüft. Das ist nach wie vor die größte Lücke im Prozess, und sie ist größer geworden, weil
gerade die Fixes die heikelsten Stellen berühren.

**Was für einen Betrieb fehlt:** ein Server-Zertifikat für den realen Hostnamen, eine
Bind-Entscheidung für den öffentlichen Listener (feste Adresse oder bewusst `0.0.0.0` mit
`MB_FEED_ALLOW_WILDCARD=1`), eine Firewall-Freigabe, und die Entscheidung, ob der Feed anonym
erreichbar sein soll oder hinter mTLS bleibt.

---

## 8. Bitte

Drei Fragen, deren Antwort den nächsten Schritt bestimmt — keine davon kann ich selbst
entscheiden:

1. **Wer prüft die zwölf PRs?** Soll ich einen gezielten Review-Auftrag mit genauem Scope
   formulieren (Consent-Rechte, RLS-Verhalten des Widerrufs, Personen-Zählung), oder kommt das
   Paket von dir? Ich würde es empfehlen: Die Fixes haben Fehler aufgedeckt, die ein Review hätte
   finden sollen, und sie selbst sind ungeprüft.

2. **Der öffentliche Listener:** anonym erreichbar oder hinter mTLS? Das ist eine
   Produktentscheidung, keine technische — der Code kann beides, `MB_FEED_BIND` entscheidet.

3. **M3:** Die Spezifikation steht. Soll ich mit dem Datenmodell und dem Event-Lifecycle
   beginnen, oder erst nach der Abnahme der Phase-A-Fixes?
