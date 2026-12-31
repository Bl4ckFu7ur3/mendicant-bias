# M2 Bericht — Server-Teil fertig, Client fehlt, ein kritischer Fehler gefunden und behoben

**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**Von:** F4tSec / L1l1ana
**Datum:** 2026-12-31

---

## 1. M1 — war bereits abgeschlossen

Der Auftrag ging davon aus, dass PR #46 noch offen ist. Das war überholt:

| | |
|---|---|
| PR #46 | **MERGED** am 2026-12-31T16:00:22Z |
| Merge-Commit | `774c364` |
| `ef854bc` im `main` | ja |
| Offene PRs davor | keine |

Nichts zu tun, nichts zu blockieren.

---

## 2. M2 — PR und Commits

| | |
|---|---|
| **PR** | [#47](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/47) |
| **Branch** | `m2/enrollment-signature` |
| **Commits** | `5fe00dc` (Feature), `bc49aef` (Overload-Fix), `bc44c7e` (**kritischer Fix**) |
| **Basis** | `main = 774c364` |
| **CI** | beide Workflows grün |

---

## 3. Der kritische Befund — und er war echt

Der unabhängige Reviewer fand, dass der **Besitznachweis umgehbar** war. Ich habe es
gegen den echten Crate-Code reproduziert, bevor ich etwas geändert habe:

```
identity key accepted by from_bytes: true
challenge=challenge-1        verify=true  verify_strict=false
challenge=totally-different  verify=true  verify_strict=false
```

`VerifyingKey::from_bytes` akzeptiert Punkte kleiner Ordnung. Mit dem **Identitätspunkt**
als „Geräteschlüssel" verifiziert die Signatur `(R = Basepoint, S = 1)` gegen **jede
beliebige Challenge** — ohne dass ein privater Schlüssel existiert.

Mein Code benutzte die nachsichtige `verify`-Variante, und der Kommentar darüber behauptete
das Gegenteil („the strict variant is chosen deliberately"). Das war schlicht falsch.

**Behoben:** `verify_strict` plus `is_weak()`-Ablehnung; `parse_public_key` weist
Punkte kleiner Ordnung zurück; **zusätzlich** validiert `Database::claim_invitation` den
Schlüssel — der Reviewer hatte gezeigt, dass die Tests `pk-<uuid>`-Strings banden, also
hätte jeder künftige Aufrufer der Datenbankschicht die Prüfung umgangen. Test-Fixtures
erzeugen jetzt echte Schlüssel.

**Regressionstests:** Identitätspunkt abgelehnt; gefälschte Signatur verifiziert nicht
für `challenge-1`, eine fremde Zeichenkette und den Leerstring; `y = -1` und ein
Punkt der Ordnung 8 abgelehnt; ein legitimer Schlüssel funktioniert weiter.

---

## 4. Was M2 liefert

### Enrollment: signierte Challenge

| Schritt | Was bewiesen wird |
|---|---|
| Einladung (Betreiber-Zertifikat) | Betreiber darf Geräte aufnehmen; Secret nur als SHA-256-Hash, 15 min |
| Claim (CA-valides Zertifikat) | Gerät kennt das Secret **und** legt seinen Ed25519-Public-Key vor |
| Signatur | Besitz des **Geräteschlüssels** — verschieden vom Zertifikatsschlüssel, überlebt Zertifikatserneuerung |
| Complete | Signatur verifiziert gegen den beim Claim gespeicherten Schlüssel, dann atomare Finalisierung |

Der Public Key wird beim Complete **aus der Einladung** gelesen, nie aus dem Request.
Beim Claim wird die kanonische Kodierung gespeichert, damit zwei Kodierungen desselben
Schlüssels nicht zwei Einladungen verbrauchen.

Die **sechsargumentige** `finalize_enrollment_with_challenge` bleibt der einzige Pfad;
Migration 0014 behauptet genau eine Overload und dass die fünfargumentige weg bleibt.

### Consent

Versionen müssen **steigen**: gleiche oder niedrigere Version wird abgelehnt, ein neuer
Grant löscht ein altes Ablaufdatum, jede Änderung schreibt ein Audit-Event mit der
Vorgängerversion, die Historie bleibt append-only.

**Ohne aktive Zustimmung fließt keine Telemetrie:** Der Intake vergleicht die
übermittelte `consent_version` mit der serverseitig gespeicherten und verlangt
`enabled`, `revoked_at IS NULL` und nicht abgelaufen. Ohne passende Zeile → 403.

---

## 5. Testmatrix

| Bereich | Tests | Ergebnis |
|---|---|---|
| Signatur: gültig, falsche Challenge, fremder Schlüssel, malformed, **schwache Schlüssel** | 8 | grün |
| Invitation: Replay, Ablauf, unbekanntes Secret, falscher Tenant | 6 | grün |
| Enrollment-Finalisierung: Race, Fingerprint-Kollision, Challenge, Tenant | 6 | grün |
| Consent: Version, Rollback, Widerruf, Historie, Audit, Rollen | 7 | grün |
| RLS als `mb_api`, Body-Limits, mTLS, Intake, Research | 30 | grün |
| **Gesamt** | **114, 0 failed** | grün |
| Clippy / fmt | 0 / sauber | |
| `make check` | grün, inkl. 195-Dateien-Secret-Scan | |
| Fresh install `0001→0015` | bestanden | |

---

## 6. Review

| | |
|---|---|
| Typ | **KI-Agent**, eigener Kontext, read-only Checkout |
| Dauer | 332 s, 27 Aufrufe |
| Urteil | **„NICHT FREIGABEFÄHIG"** wegen des kritischen Befunds |
| Blockierend | 1 kritisch (behoben), 1 hoch (behoben) |
| Nicht blockierend | 4 mittel, 2 niedrig |

Das ist **kein menschliches Sign-off**.

---

## 7. Was fehlt — klar benannt

| | |
|---|---|
| **Linux-Client** | **nicht gebaut.** `crates/agent` enthält keine Enrollment-, Schlüssel- oder Neustartlogik. Punkt 4 des Auftrags (Zustände `Not enrolled` … `Revoked`, lokale Schlüsselablage, Wiederherstellung nach Neustart, keine automatische Neuerzeugung) ist **vollständig offen**. |
| **OpenAPI** | nicht aktualisiert — Claim und Complete tragen neue Felder (`public_key`, `signature`) |
| **Test zur Key-Bindung** | entfernt statt repariert; der Reviewer nennt als plausible Ursache den globalen Unique-Index gegen RLS-Vorprüfung (mandantenübergreifend → 500 statt 403) |
| **Consent-Version ↔ Text** | Version ist eine freie Operator-Zahl ohne Bezug zu einem veröffentlichten Consent-Dokument |

---

## 8. Restrisiken

1. **Kein Linux-Client** — die Hälfte von M2 fehlt.
2. **Mandantenübergreifender Key-Konflikt** liefert 500 statt 403 (Orakel „ist dieser Key irgendwo enrollt").
3. **Key-Bindung pro Claim, nicht pro Einladung**: wer das Secret kennt, kann den Key vor dem Complete austauschen.
4. **Keine Domain-Separation** in der signierten Nachricht — sobald derselbe Schlüssel anderswo Nichtsen signiert, sind Enrollment-Signaturen nicht mehr unterscheidbar.
| Offen aus M1: C-15c (Git-History), C-15d (Prozess-Logs), CRL/OCSP, Rate-Limits.

---

## 9. Erklärung

**Kein Deployment, kein öffentlicher Endpoint, keine Produktionsfreigabe, kein Slice D.**

**Ohne ausdrückliche Zustimmung wird keine Telemetrie übertragen** — der Intake prüft
serverseitig Consent, Version, Widerruf und Ablauf; ohne passende aktive Zeile antwortet
er mit 403 und speichert nichts.

**M3 wurde nicht begonnen.**
