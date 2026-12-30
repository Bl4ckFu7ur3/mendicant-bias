# ADR-0001: Phase-2-Datenquellen und Vertrauensgrenzen

- Status: Proposed
- Datum: 2026-12-30
- Kontext: Phase 2 gleicht das lokale Linux-Paketinventar mit OSV ab und ergänzt Priorisierung aus CISA KEV.

## Entscheidung

1. OSV ist die primäre Quelle für paket-/versionsbezogene Open-Source-Advisories.
2. CISA KEV ist ein separater Exploitation-Priorisierungsfeed und kein Paket-Matcher.
3. Kein direkter Clientzugriff auf interne Datenbanktabellen.
4. Vollständige Inventare werden nicht standardmäßig an Drittquellen übertragen.
5. Unvollständige Zuordnung oder veraltete Quellen führen zu `unknown`/`stale`, nicht `not_affected`.
6. Eigene signierte Protection Releases werden erst nach Entwurf und Audit von Review-/Key-Management eingeführt.

## Konsequenzen

- Die Phase-2-Implementierung muss Distro-IDs, Distro-Versionen und versionsspezifische Paketsemantik berücksichtigen.
- OSV-API-Verhalten einschließlich Batch-Reihenfolge, Pagination und Fehlerstatus ist durch Contract-Tests abzusichern.
- KEV-Daten sind gegen das offizielle Schema zu validieren und über bestätigte CVE-IDs/Aliases anzureichern.
- Datenschutzoptionen und Payload-Preview sind Teil der Online-Abfrage.

## Referenzen

- OSV Query Batch: https://google.github.io/osv.dev/post-v1-querybatch/
- OSV Query: https://google.github.io/osv.dev/post-v1-query/
- OSV Data Sources: https://google.github.io/osv.dev/data/
- CISA KEV data and schema: https://github.com/cisagov/kev-data
- CISA KEV JSON: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
