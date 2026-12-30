# Mendicant Bias — Phase 2 Entscheidungsprotokoll

**Status:** Vorschlag zur Umsetzung, abgeleitet aus dem Audit vom 2026-12-30 und der aktuellen OSV-/CISA-Dokumentation.

**Abgeglichen mit `docs/PHASE_2_SPEC.md` am 2026-12-30.** Die vier offenen Fragen aus
Abschnitt 14 der Spezifikation sind dort aufgelöst; Abweichungen (fünf Ergebniszustände
statt drei, Ecosystem-Allowlist statt fester Liste, konfigurierbare TTL, Pagination) sind
in Abschnitt 14 der Spezifikation tabellarisch dokumentiert. Der Testplan T-01…T-16
bleibt unverändert maßgeblich.

**Ausgangsstand:** `main` bei Commit `e0aaf1b`. Phase 1 ist laut Audit in lokaler Prüfung und GitHub Actions erfolgreich. Reale native Debian-/Ubuntu-/RPM-Systemtests und ein unabhängiges Review sind noch offen.

## Entscheidung 1 — OSV als Paket-Schwachstellenquelle

**Entscheidung:** OSV wird als primäre Quelle für paket- und versionsbezogene Open-Source-Schwachstellen verwendet. Der dokumentierte `POST /v1/querybatch`-Endpunkt ist für Batch-Abfragen geeignet. Die Antwortreihenfolge entspricht der Anfrage; Antworten enthalten zunächst Vulnerability-IDs und `modified`, nicht den vollständigen Datensatz. Vollständige Datensätze werden anschließend gezielt per Vulnerability-ID geladen. Pagination muss pro betroffenem Query-Ergebnis verarbeitet werden.

- Endpunkt: `https://api.osv.dev/v1/querybatch`
- Batchgröße: maximal 1.000 Inventar-Abfragen pro Request entsprechend der bestehenden Phase-2-Spezifikation.
- `version` und versionierte PURL dürfen nicht gleichzeitig für dieselbe Abfrage gesetzt werden.
- Namen und Ecosystem-Werte sind exakt und case-sensitive zu behandeln.
- HTTP 400, 429 und 5xx sind sichtbare Fehlerzustände; keine stillen Fallbacks.
- Ein erfolgreicher HTTP-200-Response mit leerem Treffer ist ein gültiges Ergebnis, aber kein Beweis, dass ein Paket sicher oder nicht betroffen ist.

OSV dokumentiert Query-Batch, Antwortreihenfolge, Versionsregeln und Pagination: https://google.github.io/osv.dev/post-v1-querybatch/ . Die Einzelabfrage beschreibt die Ecosystem-/Package-Identifikation und Case-Sensitivity: https://google.github.io/osv.dev/post-v1-query/ .

## Entscheidung 2 — Distro- und Package-Mapping konservativ halten

**Entscheidung:** Kein generisches Mapping anhand des Paketnamens oder der bloßen Tatsache, dass `dpkg` oder `rpm` vorhanden ist.

Der Agent muss für ein belastbares Mapping mindestens erfassen:
- Distribution-ID (`ID` aus `/etc/os-release`),
- Distributionsversion (`VERSION_ID`),
- optional `ID_LIKE` und `VERSION_CODENAME`,
- Paketmanager,
- Paketname, exakte Paketversion und Paketarchitektur,
- optional Quellpaketname/-version, falls der Paketmanager dies zuverlässig liefert.

Die Ecosystem-Zuordnung erfolgt über eine explizite, versionierte Allowlist. Unbekannte Distributionen, Versionen oder Paketzuordnungen erhalten `unknown` mit maschinenlesbarem Grund; es wird kein Ecosystem geraten.

OSV führt unter anderem Debian, Ubuntu, AlmaLinux, Rocky Linux und Red Hat als abgedeckte Ecosysteme. Das bedeutet nicht, dass jedes Binärpaket automatisch korrekt auf einen OSV-Datensatz abgebildet werden kann. Die Ecosystem-Namen müssen exakt verwendet werden. Quelle: https://google.github.io/osv.dev/data/ .

**Ubuntu-Sonderfall:** OSV dokumentiert eine experimentelle Binary-to-Source-Mapping-API für Ubuntu. Sie darf in Phase 2 nicht als stillschweigende Produktionsabhängigkeit verwendet werden. Zunächst bleibt sie hinter einem expliziten experimentellen Adapter und Feature-Flag; nicht auflösbare Pakete bleiben `unknown`. Quelle: https://google.github.io/osv.dev/post-v1-ubuntu-binary-to-source/ .

## Entscheidung 3 — CISA KEV als Priorisierungssignal, nicht als Paket-Matcher

**Entscheidung:** CISA KEV wird als separater Katalog importiert und validiert. Der Abgleich mit Paket-Findings erfolgt über bestätigte CVE-IDs bzw. Alias-Beziehungen, nicht über unscharfe Textähnlichkeit von Vendor-/Produktnamen.

Zu prüfen sind mindestens:
- `catalogVersion`, `dateReleased`, `count`, `vulnerabilities`,
- `count == len(vulnerabilities)`,
- CVE-ID-Format und Pflichtfelder,
- Quell-URL und Abrufzeitpunkt,
- Dubletten und ungültige Einträge.

KEV-Mitgliedschaft bedeutet: CISA führt die CVE als bekannte, in freier Wildbahn ausgenutzte Schwachstelle. Sie ist ein starkes Priorisierungssignal, aber allein kein Beweis, dass die konkrete installierte Paketversion betroffen ist. Quelle und Schema: https://github.com/cisagov/kev-data . Offizieller JSON-Feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json .

## Entscheidung 4 — Cache und Datenalter

**Entscheidung:** Phase 2 erhält einen lokalen, begrenzten Cache. Der Cache ist für Wiederholbarkeit und Offline-Grundfunktionen erforderlich.

- Cache-Schlüssel für OSV-Details: OSV-ID plus `modified`-Zeitstempel.
- KEV-Snapshot speichert `catalogVersion`, `dateReleased`, `fetched_at` und einen lokalen Integritäts-Hash.
- Maximalalter/TTL wird konfigurierbar gehalten; Startwerte werden in der Implementierung dokumentiert und später anhand des Betriebs angepasst.
- Bei Quellenausfall darf ein vorhandener Cache weiterhin angezeigt werden, muss aber als `stale` mit Alter markiert sein.
- Veraltete oder zurückgezogene Datensätze werden nicht still als aktuell behandelt.
- Bei stale/fehlenden Quellen, unklarer Ecosystem-Zuordnung oder unvollständigem Versionsvergleich lautet der Status `unknown`, nicht `not_affected`.

Ein lokaler Hash schützt vor unbeabsichtigter Cache-Korruption, ersetzt aber keine kryptografische Herkunftsprüfung. Die Signierung eigener Protection Bundles bleibt eine spätere Phase mit dediziertem Schlüsselmanagement.

## Entscheidung 5 — Ergebniszustände

Das Datenmodell muss mindestens diese getrennten Zustände unterstützen:

- `affected`: belastbare Quelle und Versionslogik bestätigen Betroffenheit.
- `not_affected`: eine belastbare, passende Quelle erlaubt für genau dieses Ecosystem/Produkt/Version eine negative Aussage.
- `no_known_match`: kein passender Eintrag wurde gefunden; dies ist keine Sicherheitsgarantie.
- `unknown`: Zuordnung, Datenlage oder Versionsvergleich reicht nicht für eine belastbare Aussage.
- `stale`: verwendete Quelle/Cache ist älter als die konfigurierte Freshness-Grenze. Dieser Zustand kann zusätzlich zum fachlichen Ergebnis auftreten.

Kein leerer OSV-Treffer darf automatisch `not_affected` erzeugen. Ein nicht unterstütztes Distro-Mapping darf niemals als `not_affected` ausgegeben werden.

## Entscheidung 6 — Datenschutz beim OSV-Abgleich

**Entscheidung:** Vollständige Paketinventare werden nicht standardmäßig an Dritte übertragen.

Phase 2 unterstützt zunächst zwei explizit getrennte Betriebsarten:

1. **Lokale/Cache-basierte Prüfung:** Abgleich gegen lokal vorhandene, versionierte Daten. Keine Übermittlung des Geräteinventars.
2. **Online-Abfrage (Opt-in):** Nutzer/Administrator aktiviert sie ausdrücklich. Vor dem ersten Versand wird angezeigt, welche Paketnamen, Versionen und Ecosystem-Angaben an OSV übermittelt werden. Nur notwendige Felder werden übertragen; keine Hostnamen, Benutzernamen oder vollständigen Inventar-Metadaten.

Requests erhalten einen aussagekräftigen `User-Agent`; Paketdaten und vollständige Request-Bodies werden nicht in Standardlogs geschrieben. Bei 429/5xx gelten begrenzte Retries mit Backoff und sichtbarem Fehlerstatus.

## Entscheidung 7 — Signierung

**Entscheidung:** Keine selbst entwickelte Signatur-Infrastruktur in Phase 2.

Phase 2 dokumentiert Herkunft, Version, Abrufzeit, Quell-IDs und Hashes für Reproduzierbarkeit und Integritätsprüfung. Signierte, vom Mendicant-Bias-Team freigegebene Protection Bundles werden in einer späteren Phase umgesetzt, wenn Identitäten, Rollen, Review-Freigaben und Schlüsselverwahrung separat entworfen und auditiert sind.

## Offene Voraussetzungen vor Freigabe

1. Native oder VM-basierte Tests auf mindestens einer Debian-/Ubuntu- und einer RPM-basierten Distribution; Container-Tests sind zusätzlich nützlich, ersetzen native Tests aber nicht.
2. Bestehende `docs/PHASE_2_SPEC.md` Abschnitt 14 mit diesen Entscheidungen abgleichen und Widersprüche dokumentiert auflösen.
3. Unabhängiges Review des Phase-1-Agents organisieren.
4. Kein `not_affected` für nicht abgedeckte Distributionen oder stale Daten.

