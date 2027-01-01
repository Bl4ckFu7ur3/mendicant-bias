# M3 — Incident Intake & Triage: technische Spezifikation

**Status:** Entwurf zur Abnahme. Kein Code aus diesem Dokument ist implementiert.
**Grundlage:** Slice C (Intake, Consent, Challenge) und Slice D (Feed) sind gebaut; M3 baut
darauf auf und erweitert die Triage-Seite.

---

## 1. Ziel und Nicht-Ziel

**Ziel.** Linux-Endpoints melden verdächtige Ereignisse. Das Backend validiert Identität,
Tenant, Schema und Consent, speichert unveränderbar, dedupliziert, priorisiert und lässt
Triage-Agenten Klassifizierungen *vorschlagen*. Menschen bestätigen; nur unabhängig
freigegebene Erkenntnisse werden später global verteilt.

**Nicht-Ziel.** Keine automatische Veröffentlichung. Kein öffentlicher Schreibzugriff.
Keine automatische Reaktion auf Endpoints (kein „Remediation"). Kein Produktionsdeployment.

---

## 2. Datenmodell

Bestehend und wiederverwendet: `tenant_data.incident`, `incident_quarantine`,
`research_case`, `case_report`, `case_approval`, `consent`, `audit.audit_event`.

**Neu:**

### 2.1 `tenant_data.incident` (Erweiterung, additiv)

| Spalte | Typ | Zweck |
|---|---|---|
| `triage_state` | text, CHECK in (`pending`,`analysing`,`suggested`,`human_review`,`confirmed`,`rejected`) | Lebenszyklus, siehe §4 |
| `priority` | smallint, 0–100 | aus Dedup/Signal berechnet, nicht vom Client |
| `correlation_key` | text | Gruppierung gleichartiger Ereignisse |
| `first_seen_at`, `last_seen_at`, `occurrence_count` | timestamptz/int | Dedup-Fenster |
| `suggested_kind` | text, NULL | Vorschlag eines Agenten, nie verbindlich |
| `suggestion_confidence` | real, NULL | 0–1, nur zur Priorisierung |
| `suggestion_agent` | text, NULL | welcher Agent/welches Modell |
| `confirmed_by`, `confirmed_at` | text, timestamptz | menschliche Bestätigung |

**Invariante:** `suggested_*` darf niemals `confirmed_*` setzen. Ein CHECK erzwingt, dass
`triage_state='confirmed'` nur mit `confirmed_by IS NOT NULL` existiert.

### 2.2 `tenant_data.incident_cluster`

| Spalte | Typ | Zweck |
|---|---|---|
| `id`, `tenant_id` | uuid | |
| `correlation_key` | text | |
| `window_start`, `window_end` | timestamptz | Dedup-Fenster |
| `incident_count` | int | |
| `representative_incident_id` | uuid | das Ereignis, das die Gruppe vertritt |

**Unique:** `(tenant_id, correlation_key, window_start)`.

### 2.3 `tenant_data.triage_suggestion` (append-only)

Jeder Agentenlauf schreibt eine Zeile, auch wenn er zu keinem Ergebnis kommt. Das ist der
Nachweis, *dass* und *wie* ein Modell beteiligt war.

| Spalte | Typ | Zweck |
|---|---|---|
| `id`, `tenant_id`, `incident_id` | uuid | |
| `agent`, `model` | text | Herkunft |
| `proposed_class`, `confidence` | text, numeric | Vorschlag |
| `rationale` | text, max 2000 | Begründung, für Menschen |
| `input_digest` | text | SHA-256 der Eingabe, die das Modell sah |
| `created_at` | timestamptz | |

**Kein UPDATE, kein DELETE** (Trigger wie bei `consent_history`).

---

## 3. API

Alle Routen hinter mTLS. Tenant und Gerät kommen aus der Identität, **nie** aus dem Body.

### 3.1 Geräteseite

| Methode | Pfad | Zweck |
|---|---|---|
| `POST` | `/v1/incidents` | Meldung (bestehend, erweitert um Priorisierung) |
| `GET` | `/v1/devices/me/incidents?cursor=` | eigene Meldungen und ihr Triage-Status |
| `GET` | `/v1/devices/me/consents` | (bestehend) |
| `PUT` | `/v1/devices/me/consents/{category}` | **neu:** Zustimmung durch den Endnutzer, siehe §7 |

### 3.2 Analystenseite

| Methode | Pfad | Zweck |
|---|---|---|
| `GET` | `/v1/incidents?state=&priority=&cursor=` | Warteschlange, nach Priorität |
| `GET` | `/v1/incidents/{id}` | Detail inkl. Rohdaten (nur Analyst/Curator) |
| `POST` | `/v1/incidents/{id}/triage` | Triage anfordern (Agent) |
| `POST` | `/v1/incidents/{id}/confirm` | **menschliche** Bestätigung, setzt `confirmed_*` |
| `POST` | `/v1/incidents/{id}/reject` | ablehnen, mit Begründung |
| `POST` | `/v1/incidents/{id}/case` | Research-Fall anlegen/verknüpfen |

### 3.3 Fehlerformat

RFC 9457 `problem+json`, wie bestehend. Ein `reason`-Feld ist bei Revoke/Reject Pflicht
(min. 10 Zeichen) — der E2E-Test hat gezeigt, dass ein fehlendes Feld sonst als 422
auftaucht statt als klare Vertragsverletzung.

---

## 4. Event-Lifecycle

```
 received ──▶ quarantined ──▶ triage_pending ──▶ analysing
                   │                                 │
                   │                                 ▼
                   │                            suggested
                   │                                 │
                   │              ┌──────────────────┴───────────┐
                   │              ▼                              ▼
                   │        human_review ──▶ confirmed     rejected
                   │              │
                   │              ▼
                   │        case_linked ──▶ (Slice-C-Workflow: researching … published)
                   ▼
               duplicate (verworfen, verweist auf den Auslöser)
```

**Regeln:**

1. `received → quarantined` ist automatisch (jede Meldung landet zuerst dort).
2. `quarantined → triage_pending` nur, wenn Consent für die Kategorie aktiv war **zum
   Zeitpunkt der Meldung** (nicht zum Zeitpunkt der Triage — sonst könnte ein späterer
   Widerruf die Vergangenheit ändern).
3. `triage_pending → analysing` setzt ein Agent; `analysing → suggested` schreibt genau eine
   `triage_suggestion`.
4. `suggested → human_review` ist **verpflichtend**. Kein Pfad von `suggested` nach
   `confirmed` ohne Menschen.
5. `human_review → confirmed` nur durch `curator` mit `confirmed_by`.
6. `case_linked` erzeugt einen `research_case` im Zustand `received`; die
   Slice-C-Zustandsmaschine übernimmt von dort unverändert.

---

## 5. Rollen und Berechtigungen

| Rolle | darf |
|---|---|
| `mb_incident_write` (Gerät) | melden, eigene Meldungen lesen, eigenen Consent setzen |
| `mb_analyst` | Warteschlange lesen, Detail lesen, Triage anfordern, Fall verknüpfen |
| `mb_curator` | alles von analyst **plus** `confirm`, `reject`, Fall-Freigaben |
| `mb_public_read` | nur der öffentliche Feed (Slice D) |
| KI-Worker (kein DB-Login) | **nur** `triage_suggestion` schreiben, über eine enge Funktion |

**Verboten und getestet:**
- Ein Analyst darf **nicht** bestätigen (`confirm` → 403).
- Ein Gerät darf **nicht** fremde Meldungen lesen (RLS + expliziter Tenant-Filter).
- Ein KI-Worker darf **keine** `confirmed_*`-Spalte setzen — dafür existiert kein Grant.
- Ein Admin ohne Curator-Rolle darf nicht bestätigen (bestehende Regel aus Slice C).

---

## 6. Deduplizierung

**Schlüssel:** `correlation_key = SHA-256(category | rule_id | host_fingerprint_hash |
normalized_indicator_set)`. Der Hostname geht **gehasht** ein, damit der Schlüssel keine
Klartext-Identität enthält.

**Fenster:** 15 Minuten, gleitend über `first_seen_at`.

**Verhalten:**

| Fall | Ergebnis |
|---|---|
| gleicher Schlüssel im Fenster | `occurrence_count++`, `last_seen_at` aktualisiert, **keine** neue Zeile in der Warteschlange |
| gleicher Schlüssel nach Fenster | neue Zeile, verweist per `cluster_id` auf die Gruppe |
| `client_event_id` schon gesehen | 200 mit der **bestehenden** ID (idempotent), nicht 409 |

**Priorität** (0–100, serverseitig): Basis 50; `+20` bei `occurrence_count ≥ 5`; `+15` bei
Indikator-Treffer gegen eine bekannte Signatur; `−10` bei Kategorie `process_metadata`
ohne weitere Indikatoren. Der Client kann Priorität **nicht** setzen.

---

## 7. Consent — offener Punkt aus M2

Der M2-Review hat festgehalten: Zustimmung ist heute eine **Operator-Erklärung**, kein Akt
des Endnutzers. M3 schließt das:

- `PUT /v1/devices/me/consents/{category}` erlaubt dem **Gerät**, für sich selbst
  zuzustimmen oder zu widerrufen.
- Der Datensatz trägt `set_by = 'device:<device_id>'` und `source = 'device'`; die
  Operator-Variante bleibt für den Fall, dass ein Admin stellvertretend handelt, ist aber
  getrennt sichtbar.
- **Beide** Wege unterliegen derselben Regel: Version muss veröffentlicht sein
  (`consent_document`), Version muss steigen.
- Ein Widerruf durch das Gerät wirkt sofort; ein Widerruf durch den Operator ebenfalls.

Damit ist „ohne Zustimmung keine Telemetrie" nicht mehr nur eine Betreiberzusage.

---

## 8. Audit-Trail

Jede Zustandsänderung schreibt `audit.audit_event` in **derselben Transaktion**:

| Aktion | Inhalt |
|---|---|
| `incident.received` | incident_id, consent_version, correlation_key |
| `incident.deduplicated` | referenz auf den Auslöser |
| `incident.triaged` | agent, model, input_digest |
| `incident.confirmed` / `.rejected` | actor, reason |
| `case.linked` | case_id |
| `consent.granted` / `.revoked` | version, document_digest, source |

**Unveränderbarkeit:** `audit.audit_event` ist append-only (kein UPDATE/DELETE-Grant für
`mb_api`). Zusätzlich ein Trigger, der UPDATE/DELETE auch für den Owner verweigert.

---

## 9. Grenzen der KI-Agenten

Technisch erzwungen, nicht durch Konvention:

1. Der Agent schreibt **ausschließlich** in `triage_suggestion` — über eine Funktion
   `record_suggestion(...)`, die keine Spalte außerhalb dieser Tabelle berührt.
2. Der Agent hat **keinen** Grant auf `incident`, `research_case`, `case_approval`,
   `public_intel`.
3. `rationale` ist auf 2000 Zeichen begrenzt und wird als Text gespeichert; ein Agent kann
   keine Steuerzeichen in den Feed schleusen (der Feed liest ohnehin nur `approved`).
4. `input_digest` macht nachvollziehbar, **was** das Modell gesehen hat. Zwei Läufe mit
   gleichem Digest und unterschiedlichem Ergebnis sind ein Messfehler, kein Zufall.
5. Kein Agentenlauf darf einen Fall veröffentlichen. Der Pfad nach `approved` verlangt zwei
   verschiedene Curatoren (Slice C, unverändert).

---

## 10. Teststrategie

**Unit (Rust, ohne DB):** Prioritätsberechnung, `correlation_key`-Normalisierung,
Zustandsübergänge (jeder erlaubte und jeder verbotene), Grenzen von `rationale`.

**Integration (PostgreSQL, echte Rollen):**
- Dedup: gleicher Schlüssel im Fenster → eine Zeile, `occurrence_count=2`; nach Fenster →
  neue Zeile.
- Idempotenz: gleiche `client_event_id` → gleiche ID, kein zweiter Audit-Eintrag.
- Rollen: Analyst darf nicht bestätigen; Gerät darf fremde Meldung nicht lesen; KI-Funktion
  darf `confirmed_*` nicht setzen (Grant fehlt → Fehler).
- Consent: Meldung ohne aktive Zustimmung → 403, **nichts gespeichert**.
- Unveränderbarkeit: UPDATE auf `audit_event` und `triage_suggestion` scheitert.
- RLS: zwei Tenants, je eine Meldung, keiner sieht die andere — als `mb_api`, nicht als
  Superuser.

**E2E (wie `tests/e2e/client_backend.sh`):** Melden → Triage anfordern → Vorschlag lesen →
als Analyst bestätigen versuchen (403) → als Curator bestätigen → Fall entsteht.

**Abnahmekriterien** (alle müssen erfüllt sein, jede mit Beleg):

| # | Kriterium |
|---|---|
| A1 | Eine Meldung ohne aktive Consent-Zustimmung wird mit 403 abgelehnt und hinterlässt keine Zeile |
| A2 | Gleiche `client_event_id` erzeugt keine zweite Meldung |
| A3 | Gleicher `correlation_key` im 15-Minuten-Fenster erhöht `occurrence_count`, ohne die Warteschlange zu füllen |
| A4 | Ein Analyst erhält 403 auf `confirm` |
| A5 | Ein KI-Worker kann `confirmed_*` nicht setzen (Grant-Test) |
| A6 | `audit_event` und `triage_suggestion` sind für `mb_api` nicht änderbar |
| A7 | Zwei Tenants sehen ihre Meldungen nicht gegenseitig, getestet als `mb_api` |
| A8 | Ein Gerät kann für sich selbst zustimmen und widerrufen; die Version muss veröffentlicht sein |
| A9 | Der E2E-Lauf deckt Melden → Bestätigen → Fall ab und ist reproduzierbar |
| A10 | `make check-all` grün, Fresh Install 0001→0019 und Upgrade getestet |

---

## 11. Offene Entscheidungen (brauchen eine Antwort, bevor Code entsteht)

1. **Wer darf Triage anfordern?** Nur Analyst, oder auch ein automatischer Job bei
   Priorität ≥ 80? Ich würde es beim Analysten lassen, bis das Volumen es erzwingt.
2. **Wie lange bleiben Rohdaten?** Slice C sagt 30 Tage (vorläufig). Für die Triage braucht
   der Analyst die Rohdaten länger als der Feed sie je sieht. Vorschlag: Rohdaten 30 Tage,
   bestätigte Erkenntnisse dauerhaft.
3. **Darf ein Gerät seine eigene Meldung nachträglich ergänzen?** Ich würde nein sagen —
   eine Meldung ist ein Ereignis, kein Dokument.
