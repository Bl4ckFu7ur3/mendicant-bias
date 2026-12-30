# Mendicant Bias — Masterplan

**Status:** verbindliche Produktvision und Zielarchitektur; konkrete Implementierungsstände müssen anhand von Code und CI separat bestätigt werden.

## 1. Identität und Grundentscheidungen

- **Name:** Mendicant Bias
- **Architektur:** hybrid — lokale Open-Source-Clients plus zentrale gemeinschaftliche Intelligence-Dienste
- **Startplattform:** Linux
- **Kernlizenz:** Apache License 2.0
- **Agent:** Rust
- **Frontend:** Web-Dashboard und getrennte Admin-Konsole zuerst; Desktop und Android später
- **Geschäftsmodell:** Community-Funktionen frei; optionale Abos für gehostete Verwaltung, Team-Funktionen, private Bereiche und Support

## 2. Produktziel

Mendicant Bias ist ein gemeinschaftliches, kontinuierlich lernendes, defensives Cyberabwehrnetzwerk. Jeder Endgeräte-Agent ist zugleich lokaler Verteidiger und — mit ausdrücklicher Zustimmung — Sensor des Netzwerks. Das Research-Team sammelt neue Sicherheitsinformationen, untersucht Schwachstellen und unbekannte Angriffsmuster, entwickelt defensive Erkennungen und Schutzmaßnahmen, validiert diese isoliert und verteilt geprüfte Erkenntnisse signiert an die Clients.

Das System ist kein Werkzeug für unautorisierte Scans oder Angriffe. Forschung und Rekonstruktion finden ausschließlich in eigenen oder ausdrücklich autorisierten, isolierten Laboren statt. Ziel ist das Verständnis defensiver Auswirkungen, die reproduzierbare Prüfung und die Entwicklung von Gegenmaßnahmen.

## 3. Client-Grundsätze

Der Endpoint-Agent bleibt dauerhaft Open Source unter Apache 2.0. Grundlegende Schutzfunktionen und freigegebene Sicherheitsinformationen bleiben auch im kostenlosen Community-Modell zugänglich.

Der Agent soll:
- System- und Softwareinventar datensparsam erfassen.
- Schwachstellen lokal gegen freigegebene Daten abgleichen.
- lokale Systemereignisse und defensive Erkennungsregeln überwachen.
- verdächtige Ereignisse zu strukturierten Incident Reports zusammenfassen.
- signierte Protection Bundles verifizieren und lokal anwenden, soweit dies deklarative Regeln betrifft.
- grundlegende Funktionen mit lokalem Cache auch offline fortführen.
- den Nutzer über Risiken, Unsicherheiten und mögliche Fehlalarme informieren.

Der Agent erhält Zugriff auf die zentrale Intelligence über authentifizierte, versionierte APIs — nicht durch geteilte Datenbank-Passwörter oder direkten Zugriff auf interne Tabellen. Er erhält nur die für seine Identität und Rolle freigegebenen Daten.

## 4. Research- und Intelligence-Team

Die zentrale Forschung besteht aus spezialisierten KI-Agenten und menschlichen Analysten:

1. **Intelligence Collector:** importiert CVEs, OSV, CISA KEV, Herstellerhinweise und andere vertrauenswürdige Quellen; dedupliziert und normalisiert.
2. **Vulnerability Researcher:** prüft betroffene Produkte und Versionen, technische Ursache, Voraussetzungen und defensive Auswirkungen. Reproduktionen erfolgen ausschließlich in autorisierten Laboren.
3. **Attack Pattern Analyst:** korreliert neue Incident Reports und entwickelt Hypothesen über unbekannte Muster.
4. **Defense Engineer:** erstellt defensive Erkennungsregeln, Konfigurationsempfehlungen und Mitigations.
5. **Validation Agent:** prüft Regeln und Mitigations unabhängig in isolierten Testumgebungen.
6. **Intelligence Curator:** bewertet Quellen, Evidenz, Widersprüche, False Positives und Vertrauensstufe; steuert die Veröffentlichung.

KI-Agenten dürfen Inhalte analysieren und Entwürfe erstellen, aber nicht ihre eigenen Ergebnisse freigeben oder Signaturschlüssel kontrollieren. Kritische Veröffentlichungen benötigen unabhängige Prüfung und menschliche Freigabe.

## 5. Incident-Meldekreislauf

1. Der Client erkennt lokale Auffälligkeiten anhand lokaler Regeln.
2. Er erzeugt einen strukturierten, datensparsamen Bericht mit Zeit, Plattform, Regelversion, Schweregrad und begrenzten Evidenzdaten.
3. Vor Übermittlung werden konfigurierbare Datenminimierung und Redaktion angewendet.
4. Die zentrale Intake-Stelle authentifiziert und validiert die Meldung, begrenzt Missbrauch und dedupliziert ähnliche Berichte.
5. Analysten korrelieren Meldungen und eröffnen bei Bedarf einen Research Case.
6. Das Research-Team untersucht das Muster und erstellt defensive Erkennungen oder Mitigations.
7. Ein unabhängiger Validierungsprozess testet diese gegen positive und negative Testfälle.
8. Der Curator gibt freigegebene, versionierte und signierte Inhalte frei.
9. Clients laden passende Bundles, verifizieren Signatur, Gültigkeit und Version und aktivieren deklarative Regeln nach lokaler Policy.

Rohmeldungen bleiben von global freigegebener Intelligence getrennt. Eine einzelne Meldung darf niemals direkt eine globale Schutzregel ändern.

## 6. Gemeinsame Datenbereiche

- Vulnerabilities: CVE-/OSV-Referenzen, betroffene Produkte und Versionen, Quellen und Zeitstempel.
- Threat Intelligence: geprüfte Angriffsmuster und defensive Indikatoren.
- Incident Reports: eingegangene Client-Meldungen und Triage-Status.
- Research Cases: Hypothesen, Evidenz, Analyseverlauf und offene Fragen.
- Detection Rules: versionierte, deklarative lokale Erkennungsregeln.
- Mitigations: Empfehlungen, Konfigurationen und Update-Hinweise.
- Validation Results: Testumgebung, Testfallversion, Ergebnisse und bekannte Grenzen.
- Protection Releases: signierte Bundles, Zielplattformen, Mindestversionen, Ablauf und Widerruf.

Jedes Objekt braucht Provenienz, Schema-Version, Erstellungs-/Änderungszeitpunkt, Vertrauensstufe und — bei Releases — kryptografische Signatur.

## 7. Protection Bundles

Protection Bundles sind signierte, versionierte Pakete mit:
- neuen Erkennungsregeln,
- betroffenen Softwareversionen und CVE-/OSV-Referenzen,
- defensiven Indikatoren,
- Konfigurationsempfehlungen und Update-Hinweisen,
- Validierungsstatus und bekannten Einschränkungen,
- Ablauf- und Widerrufsinformationen.

In der ersten Ausbaustufe enthalten Bundles ausschließlich deklarative Daten und Regeln. Keine beliebigen ausführbaren Programme, Skripte oder Fernbefehle. Signaturprüfung allein reicht nicht: Clients prüfen zusätzlich Schema, Kompatibilität, Version, Ablauf und lokale Policy.

## 8. Sicherheits- und Datenschutzgrundsätze

- Least privilege und getrennte Identitäten für Geräte, Dienste und Menschen.
- Keine gemeinsam genutzten Datenbank-Passwörter für Clients.
- Rohmeldungen strikt von freigegebener Intelligence trennen.
- Keine Passwörter, Tastatureingaben, privaten Dokumente oder vollständigen Netzwerkdatenströme als Standardtelemetrie.
- Explizite Steuerung der geteilten Ereigniskategorien; sensible Rohdaten nur mit gesonderter Zustimmung.
- Egress- und Ressourcenbegrenzungen für Worker; keine Produktionszugänge in Laboren.
- Unabhängige Validierung, menschliche Freigabe und getrennte Signaturschlüssel.
- Widerruf, Ablauf, Rollback und nachvollziehbare Audit-Protokolle.
- Schutz gegen gefälschte Meldungen, Sybil-Verhalten, Replay und manipulierte Bundles.
- Lokale Grundfunktionen bleiben bei Ausfall der zentralen Dienste verfügbar.

## 9. Frontend

### Teilnehmer-Dashboard
- Sicherheitsübersicht und Gerätestatus
- Geräteverwaltung
- Schwachstellen und Betroffenheitsstatus
- eingegangene Schutzinformationen
- lokale Vorfälle und Meldestatus
- Schutzpaket-Version und Aktualität
- Datenschutz- und Freigabeeinstellungen
- Konto und Abo-Verwaltung

### Admin-/Research-Konsole
- neue Incident Reports und Triage-Queue
- Korrelation und Research Cases
- CVE-/Advisory-Importstatus
- Evidenz und Vertrauensbewertung
- Validierungsjobs und Ergebnisse
- Review- und Freigabeprozess
- Bundle-Erstellung, Signierung und Rollout-Status
- Audit-Protokolle und Rollenverwaltung

## 10. Abo-Modell

Die Preisgestaltung ist noch nicht final. Denkbare Stufen:

- **Community — kostenlos:** Open-Source-Agent, lokale Erkennung, grundlegender Schwachstellenabgleich, Zugriff auf freigegebene öffentliche Schutzinformationen.
- **Plus — optional:** gehostete Synchronisierung, erweiterte Historie und persönliche Berichte.
- **Team — optional:** gemeinsame Dashboards, Rollen, Audit-Aufbewahrung und Teamverwaltung.
- **Enterprise — individuell:** private Instanzen, individuelle Integrationen und Support.

Die Abo- und Billing-Komponenten bleiben technisch getrennt von Agent, Intelligence-Verteilung und Sicherheitsupdates. Ein Zahlungsproblem darf grundlegende lokale Schutzfunktionen und den Zugriff auf grundlegende freigegebene Sicherheitsinformationen nicht abschalten. Preise sind erst nach Kosten-, Datenschutz- und Marktvalidierung festzulegen.

## 11. Roadmap

### Phase 1 — Linux-Agent stabilisieren
- bestehende Implementierung auditieren
- Build, Tests, Clippy und CI verifizieren
- DPKG/RPM-Verhalten und Fehlerfälle testen
- Berechtigungen, Ausgabegrenzen, Timeouts und Datenschutz prüfen

### Phase 2 — OSV-/CISA-KEV-Abgleich
- Quellenadapter und Aktualisierungsprozess
- Paket-/Versionszuordnung mit Unsicherheitsstatus
- Offline-Cache und Datenalter
- reproduzierbare Testdaten und Vertragstests

### Phase 3 — Intelligence-Datenmodell und Backend
- API und Schema-Versionierung
- Geräteidentität und Rollen
- Vulnerability-, Finding- und Protection-Daten

### Phase 4 — Telemetrie und Incident Intake
- lokale Erkennung und Report-Format
- Datenminimierung, Einwilligung und Redaktion
- Authentifizierung, Rate Limits, Deduplizierung und Triage

### Phase 5 — Research-Team
- Collector, Vulnerability Researcher, Pattern Analyst und Defense Engineer
- nachvollziehbare Quellen und Evidenz
- menschlicher Review-Prozess

### Phase 6 — Validierungsnetzwerk
- isolierte, kurzlebige Worker
- defensive Tests und Regressionen
- unabhängige Validierung und Ressourcenlimits

### Phase 7 — Signierte Protection Bundles
- Signierung und Verifikation
- gestufter Rollout, Ablauf und Widerruf
- lokale Policy und Rollback für aktivierte Regeln

### Phase 8 — Web-Frontend
- Teilnehmer-Dashboard
- Admin-/Research-Konsole
- rollenbasierte Zugriffe und Audit

### Phase 9 — Abos und verwaltete Dienste
- Kostenmodell und Tarifgrenzen
- Billing getrennt von Schutzkern
- Datenschutz und Datenexport

### Phase 10 — Plattformausbau
- Desktop-Verwaltung
- Android mit verfügbaren öffentlichen APIs
- Windows-Agent
- weitere Integrationen nach Sicherheitsprüfung

## 12. Nicht-Ziele für die frühen Phasen

- Kein autonomer Remote-Command-Agent.
- Keine automatische Änderung produktiver Systeme durch KI.
- Keine unautorisierten Scans oder Angriffstests.
- Keine Ausführung beliebiger Inhalte aus Protection Bundles.
- Kein direkter Client-Zugriff auf interne Datenbanktabellen.
- Kein kostenpflichtiger Gatekeeper für grundlegende Schutzinformationen.
- Kein Versprechen vollständiger Angriffserkennung oder garantierter Sicherheit.

## 13. Definition of Done

Ein Modul gilt erst als umgesetzt, wenn:
- Verhalten und Grenzen dokumentiert sind,
- Unit- und relevante Integrationstests existieren,
- Fehler- und Missbrauchsfälle geprüft wurden,
- Datenformate versioniert und validiert sind,
- Berechtigungen und Datenschutz geprüft sind,
- CI-Ergebnisse erfolgreich und nachvollziehbar sind,
- offene Risiken ausdrücklich dokumentiert sind.
