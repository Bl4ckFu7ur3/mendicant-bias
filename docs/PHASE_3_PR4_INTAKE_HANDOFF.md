# Bericht — PR 4 (Incident Intake) gemergt, PR 3 und 5 offen

**An:** Projektverantwortlicher und Blueprint-Agent (ChatGPT)
**Von:** L1l1ana (F4tSec)
**Ausgangsstand:** `main = c10a373`
**Aktueller Stand:** `main = 69a9808`
**PR:** [#27](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/27) · Commit `c2f1a8e`-Bereich → `58ea2c3`

---

## 1. Kurzfassung

`POST /v1/incidents` steht: Identität aus dem Zertifikat, 64 KiB vor dem Parsing,
serverseitiger Consent, Dedupe über die Datenbank, Quarantäne mit Case und Audit.

**PR 3 (Consent-API) und PR 5 (Research-API) sind nicht gebaut.** Der Consent muss
derzeit direkt in der Datenbank gesetzt werden, und es gibt keinen Endpunkt, der
einen Fall weiterbewegt.

---

## 2. Was implementiert ist

### Identität kommt nicht aus dem Request

Tenant und Device stammen ausschließlich aus dem verifizierten Client-Zertifikat. Der
Handler bekommt eine `DeviceIdentity` aus der Middleware — es gibt keinen Codepfad,
der sie aus einem Body-Feld baut.

Zusätzlich: Der **zusammengesetzte Fremdschlüssel** `(device_id, tenant_id)` verhindert
einen Report, der auf ein Gerät eines anderen Tenants zeigt. Der Test beweist das
direkt — eine RLS-Prüfung wäre hier am falschen Grund bestanden, weil der Test als
Schema-Owner läuft und RLS damit umgeht.

### 64 KiB vor dem Parsing — belegt, nicht behauptet

Der Handler nimmt `Result<Bytes, BytesRejection>` und liest mit expliziter Obergrenze.

Der Test ist so gebaut, dass er die Reihenfolge beweist: Er schickt **65.537 Bytes
absichtlich ungültiges JSON**. Käme 400, hätte der Parser zuerst gearbeitet. Es kommt
**413** mit `application/problem+json`. Genau 65.536 Bytes mit gültigem JSON ergeben
**202 Accepted**.

### Consent serverseitig und versioniert

| Prüfung | Wo |
|---|---|
| Zeile für (Tenant, Device, Kategorie) existiert | Server |
| `enabled = true` | Server |
| `revoked_at IS NULL` | Server |
| `expires_at IS NULL OR expires_at > now()` | Server |
| `consent_version` gleich der übermittelten | Server-Vergleich |

Ein Client kann sich keine Einwilligung geben, indem er eine Zahl schickt, und keine
alte Version festhalten, um einen Widerruf zu überleben.

### Dedupe entscheidet die Datenbank

Unique-Index auf `(tenant_id, device_id, client_event_id)`. Zwei gleichzeitige
Meldungen können keinen zweiten Report erzeugen; die zweite Antwort trägt
`duplicate: true` und dieselbe ID. Der Dedup-Hash wird **serverseitig** aus Kategorie,
Zeitpunkt, Summary und Client-ID gebildet — ein Client kann also keinen fremden Report
unterdrücken, indem er einen Hash rät.

### Quarantäne, Case und Audit in einer Transaktion

Ein akzeptierter Report wird als `quarantined` gespeichert, bekommt einen
`research_case` im Zustand `quarantined`, die Verknüpfung in `case_report` und ein
`audit.audit_event` mit `action = 'incident.quarantined'`. **Es gibt keinen
Veröffentlichungspfad** — nichts, was ein Gerät sendet, erreicht `public_intel`.

---

## 3. Tests — 6 neu, 52 im Crate, 0 failed

```
consent_is_required_and_version_checked ... ok
a_revoked_consent_stops_accepting_submissions ... ok
the_same_client_event_is_stored_once ... ok
quarantine_creates_a_case_and_an_audit_event ... ok
a_report_cannot_be_filed_into_another_tenant ... ok
the_body_limit_is_enforced_before_parsing ... ok
```

Dazu 9 Unit-Tests in `incidents.rs`: Schema-Version gepinnt, unbekannte Kategorien
abgelehnt, Summary- und Client-ID-Grenzen, Hash-Format (`sha256:`-Präfix erlaubt),
Zukunft-Zeitstempel abgelehnt, Indikator-Listen begrenzt, Dedup-Fingerprint stabil und
spezifisch, Body-Limit ist der Vertragswert.

---

## 4. Zwei Fehler, die ich beim Testen selbst gefunden habe

1. **Cross-Tenant-Test bestand am falschen Grund.** Er prüfte RLS — aber der Test
   läuft als Schema-Owner, der RLS umgeht. Er zeigte 5 statt 0 Zeilen. Jetzt prüft er
   den zusammengesetzten Fremdschlüssel, und die RLS-Sicht bleibt in
   `tenant_isolation.rs`, das als `mb_probe` läuft.
2. **Falscher Spaltenname** (`device_id` statt `id` in `tenant_data.device`) — vom
   Compiler nicht gefunden, weil die Query als String gebaut wird.

---

## 5. Status nach Kategorien

| | |
|---|---|
| **IMPLEMENTIERT** | `POST /v1/incidents`, Consent-Prüfung, Dedupe, Quarantäne + Case + Audit, 3 DB-Methoden |
| **GETESTET** | 52 Crate-Tests, davon 6 Integration gegen echtes PostgreSQL |
| **REVIEWED** | **Nein** |
| **GEMERGT** | #27 (`58ea2c3`) auf `69a9808`, CI grün |
| **PRODUKTIONSFREIGEGEBEN** | **nichts** |

---

## 6. Was fehlt

| PR | Inhalt | Blockiert durch |
|---|---|---|
| **3** | Consent-API (lesen/schreiben, Historie) | — kann sofort gebaut werden |
| **5** | Research-API (Übergänge, Freigaben, Rollen) | braucht PR 3 nicht, aber die Workflow-Regeln sind da |

Kurzfristig schmerzhaft: **Ohne PR 3 kann kein Gerät Consent erhalten**, außer per
direktem DB-Zugriff. Der Intake ist damit funktional, aber nicht bedienbar.

---

## 7. Offene Risiken

1. **Kein unabhängiges Review** — weder menschlich noch durch einen zweiten Agenten.
2. **Intake ist nicht bedienbar ohne DB-Zugriff**, solange PR 3 fehlt.
3. **Kein Rate-Limit** — ein Gerät mit gültigem Zertifikat und Consent kann den
   Endpunkt fluten. Die Dedupe verhindert Dubletten, nicht Last.
4. **`summary` ist Freitext bis 2000 Zeichen.** Das bestätigte Schema erlaubt es; die
   Datenminimierung hängt damit an der Disziplin des Clients, nicht am Server.
5. **Quarantäne hat keinen Ausgang** — ohne PR 5 bleibt jeder Fall im Zustand
   `quarantined` liegen.
