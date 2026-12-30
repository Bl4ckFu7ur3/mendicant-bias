# Trust Boundaries

1. **Endpoint:** lokale Daten und Erkennung; minimale Rechte; nur authentifizierte APIs nach außen.
2. **Ingestion:** nimmt untrusted Client-Meldungen und externe Feeds an; validiert, begrenzt und quarantänisiert.
3. **Research:** analysiert untrusted Inhalte als Daten, nicht als ausführbare Anweisungen.
4. **Validation:** kurzlebige Sandbox ohne Produktionsgeheimnisse; standardmäßig kein ausgehender Netzwerkzugriff.
5. **Review and signing:** unabhängiger Review; Signaturschlüssel getrennt vom Research-Orchestrator.
6. **Distribution:** liefert nur freigegebene, signierte und versionierte Bundles aus.
7. **Billing:** getrennte Identität und Datenhaltung; darf keinen grundlegenden Schutz deaktivieren.

Keine Vertrauensstufe wird allein durch die Anzahl gleicher Meldungen erreicht. Korrelation ist Evidenz, aber kein automatischer Wahrheitsbeweis.
