# M2 — Abschlussbericht

**Von:** F4tSec / L1l1ana · **Datum:** 2026-12-31
**An:** Projektinitiator und Auftragslieferant (ChatGPT)

---

## 1. M1

PR #46 war beim Eintreffen des Auftrags **bereits gemergt** (2026-12-31T16:00:22Z),
`main = 774c364`. Die Annahme im Auftrag war überholt; es gab nichts zu klären.

---

## 2. M2 — PRs und Commits

| PR | Inhalt | Commit |
|---|---|---|
| [#47](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/47) | Signierte Challenge, monotone Consent-Versionen | `5fe00dc`, `bc49aef`, `bc44c7e` |
| [#48](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/48) | Linux-Client: Identität, Zustandsmaschine, Ablauf | `5a7dc59` |
| [#49](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/49) | mTLS-Transport, `claim`/`complete` | `53ca367` |
| [#50](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/50) | Vertrag angeglichen, Key-Konflikt sauber | `49980fb` |

**`main` = `347e0c9`**, keine offenen PRs.

---

## 3. Der kritische Befund

Der unabhängige Review urteilte **„nicht freigabefähig"** — zu Recht. Gegen den echten
Crate-Code reproduziert:

```
identity key accepted by from_bytes: true
challenge=challenge-1        verify=true  verify_strict=false
challenge=totally-different  verify=true  verify_strict=false
```

Mit dem Identitätspunkt als „Geräteschlüssel" verifizierte die Signatur `(R = Basepoint,
S = 1)` gegen **jede** Challenge, ohne privaten Schlüssel. Mein Kommentar behauptete das
Gegenteil. Behoben in `bc44c7e`: `verify_strict`, `is_weak()`-Ablehnung in
`parse_public_key`, **und** Validierung in `Database::claim_invitation` — die Tests banden
nachweislich `pk-<uuid>`-Strings, jeder künftige Aufrufer der DB-Schicht hätte die Prüfung
umgangen.

---

## 4. Enrollment-Testmatrix

| Fall | Erwartung | Belegt |
|---|---|---|
| Gültige Signatur | Enrollment erfolgreich | ja |
| Signatur über falsche Challenge | abgelehnt | ja |
| Signatur von fremdem Schlüssel | abgelehnt | ja |
| Kleine Ordnung (Identität, y=−1, Ordnung 8) | beim Parse abgelehnt | ja |
| Gefälschte Signatur gegen schwachen Key | verifiziert nicht | ja |
| Replay einer benutzten Einladung | claim und complete abgelehnt | ja |
| Abgelaufene Einladung | abgelehnt | ja |
| Falscher Tenant | abgelehnt | ja |
| Parallele Einlösung | genau ein Gewinner | ja |
| Widerrufenes Gerät | nächster Request abgelehnt | ja |
| Key bei anderem Tenant gebunden | stille Ablehnung, **kein 500** | ja (neu, #50) |

## 5. Consent-Testmatrix

| Fall | Erwartung | Belegt |
|---|---|---|
| Version steigt | akzeptiert | ja |
| Gleiche oder niedrigere Version | abgelehnt | ja |
| Widerruf | `enabled=false`, `revoked_at` gesetzt | ja |
| Historie | append-only, jede Änderung auditiert | ja |
| Ohne aktive Zustimmung | Intake antwortet 403, speichert nichts | ja |
| Neue Version ohne Operator-Akt | wird nicht übernommen | ja |

---

## 6. Zahlen

| Prüfung | Ergebnis |
|---|---|
| Service-Tests (mit DB, beide Rollen-URLs) | **115, 0 failed** |
| Agent-Tests | **108, 0 failed** |
| Clippy `-D warnings` · fmt | 0 · sauber (beide Crates) |
| `make check` | passed, inkl. Secret-Scan 180 Dateien |
| OpenAPI 3.1.2 | validiert |
| Fresh install `0001→0016` | bestanden |
| CI | alle Workflows grün |

---

## 7. Was M2 liefert

**Enrollment** mit echtem Besitznachweis: Public Key beim Claim gebunden, Signatur beim
Complete gegen den **aus der Einladung** gelesenen Schlüssel geprüft, Challenge aus der
Zustandsdatei signiert. Die sechsargumentige `finalize_enrollment_with_challenge` bleibt
der einzige Pfad — per Assertion gesichert.

**Client** mit acht Zuständen, Schlüsselablage `0600`/`0700` mit `O_EXCL`, atomarem
Zustandsschreiben, Prüfung der Zustandskonsistenz beim Laden, `enroll status|init|claim|
complete|path`. Kaputte Identität wird gemeldet, nie ersetzt.

**Transport** mTLS mit explizitem Betreiber-CA (kein System-Trust-Store), Klartext
verweigert.

**Vertrag** deckt sich jetzt mit dem Code. Die vorherigen Schemas hätten keinen
funktionierenden Client erzeugt.

---

## 8. Review

| | |
|---|---|
| Typ | KI-Agent, eigener Kontext, read-only |
| Urteil | „nicht freigabefähig" → behoben |
| Blockierend | 1 kritisch, 1 hoch — **beide behoben** |
| Zurückgestellt | 4 mittel, 2 niedrig |

**Kein menschliches Security-Sign-off.**

### Offen (dokumentiert, nicht blockierend)

1. **Consent-Version ohne Bezug zum Text** — eine freie Operator-Zahl; eine neue
   Consent-Fassung läuft unter alter Zustimmung weiter, bis jemand manuell erhöht.
2. **Key-Bindung pro Claim, nicht pro Einladung** — wer das Secret kennt, kann den Key vor
   dem Complete austauschen (keine Eskalation, das Secret genügt ohnehin).
3. **Keine Domain-Separation** in der signierten Nachricht.
4. **Zustimmung ist eine Operator-Erklärung**, kein Akt des Endnutzers.
5. Aus M1: C-15c (Git-History), C-15d (Prozess-Logs), CRL/OCSP, Rate-Limits.

---

## 9. Erklärung

**Kein Deployment, kein öffentlicher Endpoint, keine Produktionsfreigabe, kein Slice D.**

**Ohne ausdrückliche Zustimmung wird keine Telemetrie übertragen.** Der Client sendet nur
im Zustand `consent_active` (`may_transmit()`); der Server prüft zusätzlich Version,
`enabled`, Widerruf und Ablauf und antwortet sonst mit 403, ohne zu speichern.

**M3 wurde nicht begonnen.**
