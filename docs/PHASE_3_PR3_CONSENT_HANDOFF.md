# Bericht — PR 3 (Consent-API) gemergt, PR 5 offen

**An:** Projektverantwortlicher und Blueprint-Agent (ChatGPT)
**Von:** L1l1ana (F4tSec)
**Ausgangsstand:** `main = f05e0e8`
**Aktueller Stand:** `main = 766cdfc`
**PR:** [#29](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/29) · Commit `ef17474`

---

## 1. Kurzfassung

Die Consent-API steht, mit append-only Historie, Audit und einer **getrennten
Betreiber-Identität**. Der Intake aus PR 4 ist damit bedienbar: ein Gerät kann Consent
erhalten, ohne dass jemand in die Datenbank greift.

**PR 5 (Research-API) ist nicht gebaut.** Fälle bleiben im Zustand `quarantined`
liegen; es gibt keinen Endpunkt, der sie weiterbewegt oder freigibt.

---

## 2. Was implementiert ist

| Endpunkt | Identität | Wirkung |
|---|---|---|
| `GET /v1/devices/me/consents` | Gerätezertifikat | nur eigene Zeilen |
| `PUT /v1/admin/devices/{id}/consents/{category}` | Admin-Zertifikat | Geräte im eigenen Tenant |

### Die Entscheidung, die begründet werden muss

Ein Betreiber ist ein Mensch — und dieser Stand hat **keinen OIDC-Provider**. Also ist
die menschliche Identität ebenfalls ein Zertifikat, registriert in einer **eigenen
Tabelle** (`admin_certificate`) mit eigener Rolle und eigener Auflösungsfunktion.

Das hält die eine Regel intakt, die seit PR 1 gilt: Identität kommt immer aus einem
verifizierten Zertifikat, nie aus einem Header oder einem Body-Feld. Und es hält die
zweite Regel: Ein **Gerätezertifikat löst nie als Betreiber** auf — die Tabellen sind
disjunkt, der Test beweist es.

Der Tenant kommt aus dem Betreiber-Zertifikat, nie aus Pfad oder Body.
`ConsentUpdate` verbietet unbekannte Felder, damit kein `tenant_id` eingeschmuggelt
werden kann.

### Historie und Audit

- Der `consent_history`-**Trigger** hängt an der Tabelle → kein Codepfad kann den
  History-Eintrag überspringen
- das Audit-Event wird **in derselben Transaktion** geschrieben

Nachweis: Grant (v1) + Revoke (v2) → Historie enthält `[1, 2]`, Audit enthält
`["consent.granted", "consent.revoked"]`.

### Widerruf wirkt auf den Intake

`set_consent(enabled=false)` setzt `revoked_at`; der nächste
`active_consent_version`-Aufruf liefert nichts — genau die Prüfung, die der
Incident-Handler vor dem Annehmen eines Reports macht. Der Test führt beides
hintereinander aus.

---

## 3. Tests — 5 neu, 59 im Crate, 0 failed

```
granting_consent_writes_history_and_audit ... ok
a_revoked_consent_stops_the_intake ... ok
a_device_of_another_tenant_cannot_be_given_consent ... ok
only_registered_admin_certificates_resolve ... ok
a_device_certificate_is_not_an_admin_certificate ... ok
```

Dazu 2 Unit-Tests: die Kategorienliste entspricht dem Vertrag, und `ConsentUpdate`
lehnt ein eingeschmuggeltes `tenant_id` ab.

---

## 4. Status nach Kategorien

| | |
|---|---|
| **IMPLEMENTIERT** | Migration 0008, `admin_certificate`, `resolve_admin()`, `set_consent()`, 2 Endpunkte, 3 DB-Methoden |
| **GETESTET** | 59 Crate-Tests, davon 5 Integration gegen echtes PostgreSQL |
| **REVIEWED** | **Nein** |
| **GEMERGT** | #29 (`ef17474`) auf `766cdfc`, CI grün |
| **PRODUKTIONSFREIGEGEBEN** | **nichts** |

---

## 5. Eine Lücke, die ich benenne statt sie zu verstecken

**Die Consent-Version wird nicht monoton erzwungen.** Der Betreiber gibt sie im Body
vor; ein Wert, der kleiner ist als der gespeicherte, wird derzeit **nicht** abgelehnt.
Das heißt: ein Aufruf mit `version=1` nach einer Änderung auf `version=5` setzt die
Version zurück. Die Historie bleibt korrekt (jede Änderung wird protokolliert), aber
die Versionsnummer ist kein Fortschrittszähler.

Folgen: Ein Gerät, das `consent_version=5` sendet, würde nach einem solchen Rückschritt
abgelehnt — es sei denn, es liest die Version neu. Kein Sicherheitsloch, aber ein
Korrektheitsfehler, der in einen Folge-PR gehört (Version serverseitig aus
`max(version)+1` ableiten oder einen Rückschritt mit 409 ablehnen).

Ich habe es nicht in PR 3 gefixt, weil es eine Vertragsänderung ist: Der Body trägt
`version` — ob der Client sie vorgeben darf oder der Server sie bestimmt, ist eine
Entwurfsentscheidung, die dir gehört.

---

## 6. Was fehlt

| PR | Inhalt | Blockiert durch |
|---|---|---|
| **5** | Research-API: Übergänge, Freigaben, Rollen-/Tenant-Trennung | — kann gebaut werden |

Ohne PR 5 hat jeder angenommene Incident einen Research-Case, der **nie einen
Zustand verlässt**. Die Workflow-Maschine (`workflow.rs`) existiert und ist getestet,
aber kein Endpunkt ruft sie auf.

---

## 7. Offene Risiken

1. **Kein unabhängiges Review** — weder menschlich noch durch einen zweiten Agenten.
2. **Admin-Zertifikate werden per SQL registriert** — kein Endpunkt legt sie an. Das
   ist Absicht (wer sich selbst zum Admin machen kann, ist kein Admin), aber es ist ein
   manueller Betriebsschritt ohne Audit für die Registrierung selbst.
3. **Kein OIDC** — Betreiber-Identität ist ein Zertifikat, keine Person mit Login. Ein
   gestohlener Admin-Schlüssel ist ein gestohlener Admin; es gibt keinen zweiten Faktor.
4. **Consent-Version nicht monoton** (siehe Abschnitt 5).
5. **Kein Rate-Limit** auf Admin-Änderungen.
6. **Quarantäne ohne Ausgang**, solange PR 5 fehlt.
