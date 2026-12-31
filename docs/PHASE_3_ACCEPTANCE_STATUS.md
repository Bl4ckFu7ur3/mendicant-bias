# Abnahmematrix — Status gegen die Implementierung

**Stand:** 2026-12-31 · **`main`:** wird beim Merge dieses PRs gesetzt · **Service-Tests:** 93 (Lauf mit Datenbank)

Diese Datei beantwortet pro Invariante aus `PHASE_3_ACCEPTANCE_MATRIX.md` eine einzige
Frage: **Ist sie erfüllt, und wodurch ist das belegt?** Kein „teilweise" ohne Grund,
kein Häkchen ohne Test.

**Wichtig zur Testzahl:** Die 93 Tests stammen aus einem Lauf **mit** Datenbank
(`MB_OWNER_DATABASE_URL`). Ohne diese Variable melden die Integrationstests `skipped`
und zählen als bestanden — die Zahl wäre dann irreführend.

Legende: **erfüllt** = durch einen benannten Test belegt · **offen** = nicht
implementiert · **abweichend** = bewusst anders entschieden, mit Begründung.

---

## Die sechzehn Invarianten

| # | Invariante | Status | Beleg |
|---|---|---|---|
| C-01 | Identität nur aus validierten Credentials | **erfüllt** | `spoofed_identity_headers_do_not_authenticate`, `a_report_cannot_be_filed_into_another_tenant`, `foreign_device_id_is_never_modified` |
| C-02 | Einladungen einmalig, tenant-gebunden, ablaufend, gehasht | **erfüllt** | `the_full_flow_enrolls_one_device`, `a_second_completion_with_the_same_invitation_fails`, `an_expired_invitation_cannot_be_used`, `an_unknown_secret_never_resolves` |
| C-03 | Private Schlüssel erreichen die API nie | **erfüllt** | `Indicators` und alle Request-DTOs tragen `deny_unknown_fields`; kein Feld nimmt Schlüsselmaterial. Kein Test, der Schlüssel *sendet* — es gibt kein Feld dafür |
| C-04 | DPoP RFC-9449-konform, falls gewählt | **abweichend** | mTLS statt DPoP (ADR-0011). DPoP ist nicht implementiert und wird nicht behauptet |
| C-05 | Kein selbstgebautes OAuth/keine eigene Krypto | **erfüllt** | ADR-0011: rustls prüft Ketten; `aws_lc_rs` als Provider; keine eigene Signaturprüfung im Code |
| C-06 | Consent serverseitig, kategoriespezifisch, versioniert, widerrufbar | **erfüllt** | `consent_is_required_and_version_checked`, `a_revoked_consent_stops_the_intake`, `granting_consent_writes_history_and_audit` |
| C-07 | Meldungen minimiert und begrenzt | **erfüllt** | `the_body_limit_is_enforced_before_parsing` (413 vor dem Parser), `summary_and_client_id_bounds_are_enforced`, `indicator_lists_are_bounded` |
| C-08 | Meldungen privat und in Quarantäne | **erfüllt** | `quarantine_creates_a_case_and_an_audit_event`; `public_feed_has_no_tenant_or_device_columns`; kein Schreibpfad nach `public_intel` |
| C-09 | Idempotenz tenant-gebunden | **erfüllt** | `the_same_client_event_is_stored_once`; Unique-Index auf `(tenant_id, device_id, client_event_id)` |
| C-10 | Übergänge nutzen die Zustandsmaschine | **erfüllt** | `transitions_follow_the_state_machine`, `skipping_review_is_rejected`; `approved` ist über den Transitions-Endpunkt nicht erreichbar |
| C-11 | Zwei verschiedene Curators für Veröffentlichung | **erfüllt** | `one_curator_is_not_enough_and_two_distinct_are`, `ai_worker_cannot_approve`, `analyst_cannot_approve` |
| C-12 | Öffentlicher Feed nur mit expliziten DTO-Feldern | **offen** | Slice D ist nicht gebaut. `public_feed_has_no_tenant_or_device_columns` prüft nur, dass das Schema keine Tenant-/Device-Spalte hat |
| C-13 | Cursor-Pagination manipulationsfest | **offen** | Slice D. Die Research-Liste hat eine feste Grenze von 200, keinen Cursor |
| C-14 | RLS als Nicht-Superuser getestet | **erfüllt** | `tenant_sees_only_its_own_devices`, `unrelated_tenant_context_sees_nothing` (als `mb_probe`), `resolver_privileges_probe.sql` |
| C-15a | API-Antworten geben keine Geheimnisse preis | **erfüllt** | `an_invalid_body_is_not_echoed`, `an_oversized_body_is_not_echoed`, `a_database_failure_stays_opaque`, `problem_documents_carry_no_internal_detail` |
| C-15b | Keine Credential-Muster in **getrackten Arbeitsbaum-Dateien** | **erfüllt, begrenzt** | `scripts/check_secrets.py` mit `--selftest`, in `make check` und CI. Umfang: `git ls-files`, neun Muster, sichtbare Allowlist — **nicht** History, **nicht** untracked, **nicht** Artefakte |
| C-15c | Git-**History** frei von Geheimnissen | **offen** | nicht implementiert. Optionaler Pre-Release-Task (gitleaks); History-Rewrite nur mit ausdrücklicher Freigabe des Eigentümers |
| C-15d | Prozess-Logs (stdout/stderr) im Betrieb frei von Geheimnissen | **offen** | nicht implementiert; braucht Deployment- und Log-Harness. **Nicht** durch Antwort-Tests abgedeckt |
| C-16 | Proxy-Terminierung nur mit Konfiguration | **erfüllt** | `spoofed_identity_headers_do_not_authenticate`; der Dienst terminiert TLS selbst, Proxy-Betrieb ist in `DEPLOYMENT.md` ausgeschlossen |

**Bilanz: 12 erfüllt + 1 erfüllt-mit-Grenze (C-15b), 1 abweichend, 4 offen**
(C-12, C-13 aus Slice D; C-15c History; C-15d Prozess-Logs).

---

## Was das *nicht* bedeutet

Die Matrix selbst sagt es: „Passing it is not a production approval." Ein grüner Test
belegt, dass ein Pfad das tut, was der Test prüft — nicht, dass es keinen anderen Pfad
gibt. Konkret offen und nicht durch Tests abgedeckt:

- **C-15 deckt Antworten ab, nicht Prozess-Logs.** Die Tests prüfen, was zurückkommt;
  ein Log-Aggregator-Scan der Serverausgabe fehlt weiterhin.
- **C-03 hat keinen Test, der Schlüsselmaterial sendet** — weil es kein Feld dafür
  gibt. Ein Angreifer könnte trotzdem versuchen, Material in `summary` zu schreiben;
  das ist Freitext und wird nicht gefiltert.
- **C-01 ist auf der Ebene der Handler belegt**, nicht Ende-zu-Ende über eine echte
  TLS-Verbindung mit einem echten Fremdzertifikat. Die TLS-Tests decken den Handshake
  ab, die HTTP-Tests die Identitätsauflösung — die Kombination ist nicht als ein Test
  gebaut.

---

## Nächste Schritte zur vollständigen Abnahme

1. **C-12 und C-13** brauchen Slice D: den Veröffentlichungspfad und die
   Cursor-Pagination.
2. **C-15** ist für Antworten geschlossen; ein Scan der Prozess-Logs (stdout/stderr)
   in einer echten Deployment-Umgebung fehlt weiterhin.
3. **C-03** sollte einen Test bekommen, der versucht, Schlüsselmaterial in `summary`
   zu schmuggeln, und dokumentiert, dass es als Freitext ankommt (das bestätigte
   Schema erlaubt es).
4. Ein **Ende-zu-Ende-Test** über eine echte TLS-Verbindung mit fremdem Zertifikat
   würde C-01 auf der Ebene schließen, auf der es zählt.
