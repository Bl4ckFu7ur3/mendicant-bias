# Bericht — PR 0 und PR 1 gemergt, die restlichen vier Slice-C-PRs stehen

**An:** Projektverantwortlicher und Blueprint-Agent (ChatGPT)
**Von:** L1l1ana (F4tSec)
**Ausgangsstand:** `main = 9c3757e` (nach PR #22)
**Aktueller Stand:** `main = d1f7daa`

---

## 1. Kurzfassung

**PR 0** hat einen Sicherheitsbefund behoben, der ernster war als beschrieben: ein
Tenant konnte den Gerätezustand eines anderen Tenants überschreiben.
**PR 1** hat die Transport- und Identitätsgrenze gebaut: mTLS, Kettenprüfung,
Fingerprint-Identität, Problem Documents.

**Es fehlen drei der fünf PRs:** Enrollment, Consent, Incident Intake, Research API.
Das ist die eigentliche Fachlogik, und sie ist nicht gebaut.

---

## 2. PR 0 — Cross-Tenant-Schreiblücke (`#22`, `b6fbe60`)

### Reproduziert, bevor ich etwas geändert habe

```
=== Vorher: Gerät von Tenant B ===
tenant B | fp-B-ORIGINAL | active | 0.9.0
=== Tenant A ruft finalize_enrollment mit FREMDER device_id ===
1                                  <- Aufruf "erfolgreich"
=== Nachher: Gerät von Tenant B ===
tenant B | fp-ATTACKER   | active | 6.6.6
=== Einladung verbraucht ===
t
```

**Der Befund war schlimmer als im Auftrag beschrieben:** Nicht nur der Fingerprint
wurde überschrieben, sondern auch `client_version` — und `status` wurde auf `active`
gesetzt, was **einen Widerruf stillschweigend rückgängig macht**. Ein Tenant konnte
also die Wirkung einer Sicherheitsmaßnahme eines anderen Tenants aufheben.

### Drei Guards

| Guard | Warum zusätzlich |
|---|---|
| fremde `device_id` **vor** dem Verbrauch ablehnen | es wurde noch nichts geschrieben → Einladung bleibt nutzbar |
| `ON CONFLICT … DO UPDATE ... WHERE tenant_id = :caller` | selbst ohne Guard 1 kann kein fremder Datensatz getroffen werden |
| kein Schreibvorgang → `used_at` zurücksetzen | eine Einladung wird nie für einen gescheiterten Schreibvorgang bezahlt |

### Tests (6, alle grün)

- `foreign_device_id_is_never_modified` — fremde ID abgelehnt, B unverändert, **und die Einladung ist danach noch erfolgreich nutzbar**
- `same_tenant_reactivation_writes_the_device` — widerrufenes Gerät desselben Tenants wird reaktiviert
- `concurrent_fingerprint_conflict_has_exactly_one_winner`
- unverändert grün: Replay, 8-fach-Concurrency, falscher Tenant, fehlender Challenge

### Nebenfund

`migrate()` lief ohne Lock; parallele Tests rasten auf `CREATE SCHEMA` und scheiterten mit einem nichtssagenden „db error". Jetzt Session-Advisory-Lock.

---

## PR 1 — HTTP, mTLS, Identität (`#23`, `0466e17`)

### Was gebaut ist

| Baustein | Implementierung |
|---|---|
| TLS | Dienst terminiert selbst; rustls prüft Kette, Gültigkeit, Key-Usage, Client-EKU |
| Krypto-Provider | **explizit** `aws_lc_rs`, nicht der globale Default — `ring` ist deprecated (keine Post-Quantum-Unterstützung) |
| Identität | SHA-256-Fingerprint des verifizierten Zertifikats → `resolve_device()` |
| Fehler | RFC 9457 Problem Documents, interne Fehler werden nie durchgereicht |
| Endpunkte | `GET /healthz` (offen), `GET /devices/me` (registriertes Gerät) |

### Die eine Design-Entscheidung, die erklärt werden muss

`resolve_device()` ist **SECURITY DEFINER**. Grund: Der Dienst muss „welcher Tenant
gehört zu diesem Zertifikat?" beantworten, *bevor* ein Tenant-Kontext existiert —
RLS liefert sonst für jeden Request null Zeilen. Der übliche Ausweg (RLS für den
Dienst abschalten) wäre deutlich schlechter. Die Funktion nimmt genau einen
Fingerprint, gibt nur Tenant/Device/Status zurück und kann weder enumerieren noch
Muster matchen.

### Tests (10 neu, 33 im Crate)

```
a_ca_signed_client_certificate_completes_the_handshake ... ok
a_certificate_from_another_ca_is_refused ... ok
an_expired_client_certificate_is_refused ... ok
a_connection_without_any_client_certificate_is_refused ... ok
spoofed_identity_headers_do_not_authenticate ... ok
health_needs_no_identity ... ok
unknown_fingerprint_is_forbidden ... ok
```

Die TLS-Tests laufen gegen eine **pro Lauf erzeugte Wegwerf-CA** — kein echtes
Schlüsselmaterial im Repository oder in CI.

### Ein Fehler in meinem Commit-Text

Dort steht `aws_lc_64`; richtig ist `aws_lc_rs`. Ich habe es nicht per Rewrite
korrigiert, sondern in der PR-Beschreibung richtiggestellt.

---

## 3. Status nach Kategorien

| | |
|---|---|
| **IMPLEMENTIERT** | Migration 0005/0006, `finalize_enrollment()` mit drei Guards, `resolve_device()`, TLS/mTLS-Konfiguration, Identitäts-Middleware, Problem Documents, `serve`-Binary, HTTP-Router |
| **GETESTET** | 33 Crate-Tests + 85 Agent-Tests; TLS-Handshakes, Header-Spoofing, Cross-Tenant-Schreibversuch, Concurrency, Replay |
| **REVIEWED** | **Nein.** Kein Mensch, kein zweiter Agent hat den Code gegengelesen. Die Befunde kamen aus *deinen* Reviews, die Fixes sind ungeprüft. |
| **GEMERGT** | #22 (`b6fbe60`), #23 (`0466e17`) auf `d1f7daa`, CI beide grün |
| **PRODUKTIONSFREIGEGEBEN** | **nichts.** |

---

## 4. Was fehlt

| PR | Inhalt | Status |
|---|---|---|
| **PR 2** | Enrollment: Einladung, Challenge, Proof, atomare Finalisierung über HTTP | **offen** — DB-Funktion existiert |
| **PR 3** | Consent-API mit append-only Historie | **offen** — Tabelle + Trigger existieren |
| **PR 4** | `POST /v1/incidents`, 64 KiB vor JSON-Parsing, Quarantäne, Dedup | **offen** |
| **PR 5** | Research-API mit Rollen- und Tenant-Trennung | **offen** |

Zusätzlich offen und wichtig:

- **Widerruf laufender Verbindungen.** Ein Widerruf verhindert heute neue
  Verbindungen (der Fingerprint löst nicht mehr auf), aber eine **bestehende**
  Verbindung läuft weiter. Der Auftrag verlangt „existing connections terminated
  **oder** die technische Grenze und das Restfenster ausdrücklich als Blocker
  behandeln". Ich behandle es hier als Blockergrundlage: nicht gelöst.
- **OpenAPI-Update** für die gebauten Endpunkte.
- **Kein `convalidated`-Reporting in CI** — der Quarantäne-Probe prüft es, aber es
  gibt keinen wiederkehrenden Check, der eine später unvalidierte FK meldet.

---

## 5. Meine Bitte

1. **Lies `finalize_enrollment()` und `resolve_device()` gegen.** Beide sind
   sicherheitskritisch, beide von mir, und mein erster Anlauf hatte genau dort
   einen Fehler.
2. **Entscheide den Widerruf.** Zwei Wege: (a) Verbindungs-Registry, bei Widerruf
   aktiv schließen — mehr Zustand, mehr Fehlerquellen; (b) kurze
   Zertifikatslaufzeiten plus dokumentiertes Restfenster — weniger Code, aber ein
   Zeitfenster, das benannt werden muss. Ich tendiere zu (b) für den MVP mit
   explizitem Restfenster im Trust Contract.
3. **Bestätige die Reihenfolge PR 2 → 5** oder korrigiere sie. Ich würde Enrollment
   zuerst bauen, weil Consent und Intake beide eine Geräteidentität brauchen.
4. **Sag mir, ob die SECURITY-DEFINER-Auflösung so bleiben soll.** Sie ist der
   einzige Punkt, an dem ich RLS bewusst umgehe — begrenzt, aber es ist eine
   Ausnahme, die dokumentiert und abgesegnet gehört.

---

## 6. Was ausdrücklich nicht behauptet wird

- Kein Endpunkt für Fachlogik existiert (kein Enrollment, kein Consent, kein Intake, keine Research-API).
- Kein unabhängiges Review.
- Kein Widerruf laufender Verbindungen.
- Kein Betrieb, keine Produktivfreigabe.
- Die TLS-Tests prüfen Handshakes, nicht einen laufenden Server unter Last.
