# Mendicant Bias — Phase 2 Implementierungsplan

**Ziel:** Lokaler, nachvollziehbarer Schwachstellenabgleich des Linux-Paketinventars mit OSV und CISA KEV. Diese Phase implementiert keine zentrale Multi-Tenant-Datenbank, keine KI-Research-Orchestrierung, keine Incident-Telemetrie und keine ausführbaren Protection Bundles.

**Voraussetzungen:**
- Phase-1-Baseline `e0aaf1b` erhalten; vorhandene Agentenfunktionen und CI nicht ersetzen.
- `docs/PHASE_2_SPEC.md` (T-01 bis T-16) und `docs/PHASE_2_DECISIONS.md` als gemeinsame Grundlage nutzen.
- Native Distributionstests und unabhängiges Review als offene Phase-1-Risiken weiterführen.

## Schritt 0 — Baseline einfrieren

- Frischen Klon von `main` erstellen und Commit notieren.
- Bestehende Tests/CI unverändert ausführen.
- Arbeitsbranch `feature/phase-2-osv-kev` erstellen.
- Bestehende Spezifikation und die Abschnitte 14 sowie T-01…T-16 lesen.
- Abweichungen zwischen Spezifikation, Audit und Entscheidungsprotokoll als ADR dokumentieren.

## Schritt 1 — Inventar für Ecosystem-Matching erweitern

- `/etc/os-release` sicher und ohne Shell-Ausführung parsen.
- Mindestens Distribution-ID und VERSION_ID strukturiert ausgeben; optional ID_LIKE und VERSION_CODENAME.
- Paketname, exakte Paketversion, Paketarchitektur und Paketmanager erhalten.
- Quellpaketname/-version nur dann übernehmen, wenn der jeweilige Paketmanager dies verlässlich bereitstellt.
- Unbekannte/fehlende Felder als `null` abbilden, nicht erraten.
- JSON-Schema und Regressionstests erweitern.

## Schritt 2 — Versioniertes Ecosystem-Mapping

- Eine explizite Mapping-Datei/Registry für unterstützte Distro-ID- und Versionsfamilien anlegen.
- Zunächst nur Ecosysteme freigeben, für die Package-Namenskonvention und Versionssemantik anhand von OSV-Daten und Distributionstests belegt sind.
- Ubuntu Binary-to-Source nur experimentell und explizit opt-in integrieren; keine Abhängigkeit von experimentellen Endpunkten im Default-Pfad.
- Nicht unterstützte Pakete/Distros mit `unknown` und Reason-Code ausgeben.
- Debian-/RPM-Versionsvergleiche nicht durch generisches SemVer ersetzen.

## Schritt 3 — OSV-Adapter

- Typisierte Request-/Response-Modelle für `POST /v1/querybatch` implementieren.
- Batches auf höchstens 1.000 Items begrenzen.
- Reihenfolge von `results` exakt auf Input-Index abbilden.
- Pro Ergebnis `next_page_token` korrekt weiterverarbeiten.
- Vulnerability-Details anhand OSV-ID laden und anhand `modified` cachen.
- Timeout, Antwortgrößenlimit, JSON-Validierung, begrenzte Retries und Backoff einbauen.
- 400, 429 und 5xx als sichtbare Quellenfehler erhalten.
- Live-API-Tests nicht als Pflicht in normaler CI ausführen; deterministische Mock-/Fixture-Vertragstests verwenden.

## Schritt 4 — CISA-KEV-Adapter

- Offiziellen CISA-JSON-Feed abrufen.
- Katalogschema validieren und `count` gegen Arraylänge prüfen.
- CVE-IDs normalisieren und Dubletten behandeln.
- `catalogVersion`, `dateReleased`, `fetched_at` und Quellen-URL persistieren.
- KEV-Einträge nur über bestätigte CVE-ID-/Alias-Beziehungen mit OSV-Findings verbinden.
- KEV als Priorisierungssignal anzeigen; nie allein als Paket-Betroffenheit werten.

## Schritt 5 — Cache und Freshness

- Begrenzten, atomar geschriebenen lokalen Cache implementieren.
- Cache-Korruption und unvollständige Downloads erkennen.
- Freshness konfigurierbar machen.
- Quelle nicht erreichbar: letzten gültigen Cache nur mit `stale`-Kennzeichnung verwenden.
- `not_affected` bei stale Daten, unvollständiger Ecosystem-Zuordnung oder unklarer Versionssemantik verbieten.
- Offline-Verhalten mit Fixtures und absichtlich gesperrtem Netzwerk testen.

## Schritt 6 — Ergebnis- und JSON-Modell

Mindestens:
- `affected`
- `not_affected`
- `no_known_match`
- `unknown`
- unabhängiges Freshness-Feld oder `stale`-Flag

Jedes Finding enthält Quellenreferenzen, OSV-ID/CVE-Aliases, Package-Identität, installierte Version, Ecosystem-Mapping, Zeitstempel, Datenalter und Reason-Codes. Keine unbelegte Aussage „sicher“ oder „nicht betroffen“ aus einem leeren Treffer ableiten.

## Schritt 7 — Tests

Die vorhandenen T-01…T-16 der Phase-2-Spezifikation sind maßgeblich. Zusätzlich sicherstellen:
- korrekte Zuordnung bei leerem Treffer und Response-Reihenfolge,
- Teil-Pagination in einzelnen Batch-Ergebnissen,
- 400/429/5xx/Timeout/ungültiges JSON,
- KEV `count`-Mismatch und ungültige CVE-ID,
- OSV-Datensatz mit `modified`-Änderung,
- `withdrawn`-Datensatz,
- stale Cache und Offline-Betrieb,
- unbekannte Distribution und unbekanntes Ecosystem,
- keine Paketdaten im Standard-Log,
- Opt-in-Übertragung zeigt die tatsächlich gesendeten Felder an.

## Schritt 8 — CI und Release-Gate

- `cargo fmt`, `cargo test`, `cargo clippy -D warnings`, Release-Build.
- Schema-/Fixture-Validierung, Doku-/Config-Prüfung, Advisory-Check.
- Contract-Tests mit fixierten Fixtures ohne externe Netzwerkabhängigkeit.
- Keine Phase-2-Freigabe, solange einer der T-01…T-16-Tests fehlt oder fehlschlägt.
- Pull Request mit Testmatrix, Datenschutzbeschreibung und offenen Risiken erstellen.

## Abnahmekriterien

Phase 2 gilt erst als abgeschlossen, wenn:
1. Paket-/Distro-Mapping nachvollziehbar und getestet ist.
2. OSV- und KEV-Adapter alle Fehler- und Freshness-Fälle korrekt behandeln.
3. `unknown`/`no_known_match` nicht als `not_affected` fehlinterpretiert werden.
4. Lokale/Cache-Prüfung ohne Netzwerk funktioniert.
5. Online-Abfragen standardmäßig nicht ungefragt das vollständige Inventar übertragen.
6. Alle spezifizierten Tests und CI-Jobs grün sind.
7. Ergebnisformat, Grenzen, Quellen und offene Risiken dokumentiert sind.
