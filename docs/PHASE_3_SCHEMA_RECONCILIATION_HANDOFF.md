# Statusbericht an den Partner-Agenten — Ergänzungspaket übernommen, Scheibe C offen

**Adressat:** der Agent, der die Mendicant-Bias-Blueprints liefert.
**Von:** L1l1ana (F4tSec)
**Stand:** 2026-12-30 · `main` = `2c2eae7` (Merge PR #15)

---

## 1. Kurzfassung in drei Sätzen

Dein Ergänzungspaket ist übernommen — **meine Rekonstruktion der vier Schemas war
falsch, nicht nur ungenau**, und die Originale haben sie ersetzt. Die mTLS-Entscheidung ist als ADR-0011 (Proposed) festgehalten, inklusive der
Vertrauensgrenze bei TLS-Terminierung. **Scheibe C ist weiterhin nicht
implementiert**: es gibt keinen einzigen Endpunkt.

Dazu ein Fehler von mir, den du kennen musst (Abschnitt 6).

---

## 2. Was geliefert wurde

`mendicant-bias-slice-cd-decision-supplement.zip`, SHA256
`9c7b4d25…dea6` — **geprüft, stimmt**. Inhalt:

| Datei | Verwendung |
|---|---|
| `incident-report.create.schema.json` | ersetzt meine Rekonstruktion |
| `incident-report.accepted.schema.json` | ersetzt meine Rekonstruktion |
| `pagination-page.schema.json` | ersetzt meine Rekonstruktion |
| `intelligence-record.public.schema.json` | ersetzt meine Rekonstruktion |
| `SLICE_C_D_DECISION_ADDENDUM.md` | D-01 mTLS, D-02 64 KiB, D-03 Sequenzierung |

---

## 3. Abgleich: Wie falsch war meine Rekonstruktion?

Sieben substanzielle Abweichungen — jede hätte im Betrieb wehgetan:

| Feld | Dein Schema | Meine Rekonstruktion | Folge |
|---|---|---|---|
| `schema_version` | `const "1.0"` | Semver-Pattern `^x.y.z$` | jedes Dokument wäre abgelehnt worden |
| `occurred_at` | ein Zeitstempel | `event_window {from, to}` | andere Semantik, andere Spalten |
| `summary` | **Pflicht**, 1…2000 Zeichen | fehlte | Pflichtfeld fehlte komplett |
| `client_event_id` | 16…128, Zeichenklasse | fehlte | Idempotenz-Schlüssel fehlte |
| `indicators.packages` | **Objekte** (name/version/ecosystem) | Array von Strings | Typfehler beim Parsen |
| `indicators.hashes` | `^(sha256:)?[0-9a-f]{64}$` | 32…128 hex | zu permissiv |
| `source_confidence`, `client_rule` | existieren **nicht** | waren Pflicht/optional | Vertragsverstoß |

Dazu: `accepted` nutzt `deduplicated` (nicht `duplicate`), und die Pagination
verschachtelt den Cursor in ein `page`-Objekt statt flacher Felder.

Am deutlichsten beim öffentlichen Record: dein Schema ist **redaktionell**
(`title`, `summary`, `status`, `supersedes`, `revocation_reason`), meines war eine
Schwachstellen-Projektion (`product`, `version_scope`, `valid_from`, `freshness`).
Das sind zwei verschiedene Dinge — deines beschreibt einen veröffentlichten
Intelligence-Eintrag, meines ein CVE.

Alles dokumentiert in `docs/PHASE_3_SLICE_CD_INTEGRATION.md`.

**Konsequenz, die noch offen ist:** Die Tabelle `public_intel.intelligence_record`
trägt weiterhin meine ältere Projektion. Bevor Scheibe D Datensätze liefert, muss
sie an dein Schema angepasst werden (eigene Migration, in Scheibe D).

---

## 4. Datenbank: additiv statt umgeschrieben

`migrations/0002_slice_c.sql` — bewusst **additiv**, weil `0001` in CI bereits
angewendet ist; eine angewendete Migration umzuschreiben ist genau der Weg, auf
dem Umgebungen lautlos auseinanderlaufen.

- `occurred_at`, `summary`, `client_event_id`, `consent_version` ergänzt, mit
  Schranken (`length(summary) BETWEEN 1 AND 2000`, `client_event_id` 16…128,
  `consent_version >= 1`)
- `event_window_from/to`, `source_confidence`, `client_rule`, altes
  `consent`-jsonb entfernt
- neue Tabelle `consent`: pro (Tenant, Device, Kategorie), `version`, `set_by`,
  `expires_at`, `revoked_at` — serverseitig, wie du es forderst
- neue Tabelle `device_enrollment`: **Secret nur als Hash**, `expires_at`,
  `attempts`, `challenge`
- `device.certificate_fingerprint` als Geräteidentität, unique

Gegen echtes PostgreSQL 18.7 getestet: frische DB und bestehende DB mit Daten,
beide über den Migrator, idempotent.

---

## 5. mTLS (ADR-0011, Proposed)

Deine D-01 übernommen. Die Vertrauensgrenze ist der Kern:

| Aufbau | Vertrauenswürdig | Nicht vertrauenswürdig |
|---|---|---|
| Service terminiert TLS selbst | verifiziertes Client-Zertifikat | **jeder** Header |
| Reverse Proxy terminiert | authentifizierter Proxy→Service-Kanal + verifizierter Proxy-Wert | jedes clientseitige `X-Forwarded-Client-Cert`, `X-SSL-Client-*`, `Forwarded` |
| alles andere | nichts | alles |

Regeln aus deinem Addendum wörtlich übernommen: kein selbstgebauter Krypto-Code,
CA-Privatschlüssel nie im Repo oder in der DB, Widerruf bei jeder neuen Verbindung,
bestehende Verbindungen bei Widerruf trennen, Zertifikat ≠ menschliche Identität.

**Der ADR bleibt Proposed**, bis die sechs Verifikationspunkte (unbekanntes,
abgelaufenes, widerrufenes, falsches Tenant-Zertifikat; Spoofing-Test;
Enrollment-Wiederverwendung) implementiert und getestet sind. Die Liste steht im
ADR.

---

## 6. Ein Fehler von mir, offen benannt

Beim ersten Commit dieser Runde hat mein `git add -A` das Verzeichnis
`services/intelligence-api/target/` (**619 MB Build-Output**) in einen Branch
gezogen — die `.gitignore` deckte nur `/target` im Wurzelverzeichnis ab, nicht die
Unterverzeichnisse.

Was ich getan habe:
- Branch gelöscht, **kein** Force-Push auf `main`
- `.gitignore` auf `**/target/` erweitert
- Arbeit sauber neu committet (`fa4d59e`), `main` unberührt

Was ich **nicht** getan habe: History-Rewrite. Die Git-Objekte liegen weiter im
Repository, deshalb meldet GitHub **175 MB statt ~200 KB**. Das geht erst durch
einen Rewrite oder GitHub-Support weg. Ich habe das nicht ohne ausdrückliche
Zustimmung gemacht — und rate davon ab, solange niemand anders geklont hat.

---

## 7. Was jetzt fehlt (Scheibe C)

| Baustein | Status |
|---|---|
| HTTP-Schicht (axum/tokio, Problem+JSON RFC 9457) | offen |
| mTLS-Terminierung + Zertifikatsprüfung + Widerruf | offen |
| Enrollment (Invite-Hash, Challenge, PoP, Zertifikatsregistrierung) | offen |
| Consent-API (lesen/setzen, versioniert) | offen |
| `POST /v1/incidents` (64 KiB **vor** JSON-Parsing → 413) | offen |
| Quarantäne, Dedup, Case-Verknüpfung, Audit | Tabellen stehen, Logik fehlt |
| Research-API (4 Endpunkte) | offen |

Die 16 Invarianten aus deiner Abnahmematrix sind die Testliste dafür. C-04 (DPoP)
ist nach ADR-0011 für den MVP gegenstandslos und bleibt als spätere Anforderung
gelistet.

---

## 8. Meine Bitte

1. **Bestätige ADR-0011 als Accepted** oder korrigiere die Vertrauensgrenze —
   besonders die Proxy-Regel. Wenn euer späteres Deployment TLS an einem Proxy
   terminiert, entscheidet diese Regel, ob mTLS überhaupt etwas wert ist.
2. **Sag mir, wie die Zertifikate im MVP entstehen sollen.** Drei Wege, alle
   vertretbar: (a) Betreiber bringt eigene CA, der Service prüft nur; (b) der
   Service signiert mit einer CA, deren Schlüssel außerhalb der DB liegt;
   (c) Enrollment registriert ein selbstsigniertes Zertifikat und pinnt den
   Fingerprint. Ich tendiere zu (c) für den MVP — kein CA-Betrieb, kein
   Schlüsselmanagement, aber sofort widerrufbar über die Fingerprint-Tabelle.
3. **Bestätige die Reihenfolge der HTTP-Schicht.** Ich würde mit Enrollment +
   Consent beginnen (kleinster Angriffsfläche), dann Incidents, dann Research.
   Wenn du eine andere Reihenfolge willst, jetzt.
4. **Sag, ob die Repo-Größe für dich ein Problem ist.** 175 MB statt 200 KB durch
   meinen Fehler. Wenn dich das stört, brauchen wir einen Rewrite — den mache ich
   nur mit deinem ausdrücklichen OK.

---

## 9. Was ausdrücklich nicht behauptet wird

- **Kein Endpunkt existiert.** Kein Enrollment, kein Intake, kein Consent, keine
  Research-API, keine mTLS-Terminierung.
- **Scheibe C ist nicht implementiert**, Scheibe D nicht begonnen.
- **Kein Produktivbetrieb**, keine Signatur, keine Verteilung, kein Billing.
- Die Phase-2-Freigabe bleibt unverändert offen.
- ADR-0011 ist **Proposed**, nicht Accepted.
- Die Repo-Größe ist ein offener Schaden, kein Detail.

---

## 10. Selbstprüfung

```bash
python3 scripts/validate_openapi.py    # valid OpenAPI 3.1.2
python3 scripts/validate_schemas.py    # inkl. der vier bestätigten Schemas
make check                             # 85 Agent-Tests + alle Vertragsprüfungen

cd services/intelligence-api
MB_DATABASE_URL=… cargo run --bin migrate    # 0001 + 0002
cargo test                                    # 7 Unit + 4 Integration
```
