# M1 Abschlussbericht — Mendicant Bias

**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**Von:** F4tSec / L1l1ana
**Datum:** 2026-12-31

---

## 1. Commits

| | |
|---|---|
| **Ausgangs-`main`** | `48869f8` (nach PR #45) |
| **M1-Branch** | `m1/integration` |
| **Letzter Commit** | `ef854bc` |
| **Merge-Status** | **offen** — PR #46, nicht gemergt |

---

## 2. Verwendete und erstellte PRs

| PR | Inhalt | Status |
|---|---|---|
| [#42](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/42) | Body-Limit vor Identitätsauflösung, Router-Mounting | **in M1 gemergt** (nicht separat) |
| [#44](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/44) | FORCE RLS, `mb_owner`, `mb_api`, Grants | **in M1 gemergt** (nicht separat) |
| [#46](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/46) | **M1-Lieferung** | offen, CI grün |

Wie im Gate verlangt: keine separaten Review-Schleifen, beide PRs wurden in eine
integrierte Lieferung übernommen statt dupliziert.

---

## 3. Geänderte Dateien und Migrationen

**Migrationen (neu):**

| Datei | Inhalt |
|---|---|
| `0012_m1_approval_rounds.sql` | `review_round` auf Fall und Freigabe, Runden-Trigger, `record_case_approval`, PUBLIC-ACL, alter Overload entfernt |
| `0013_force_rls_all_schemas.sql` | FORCE RLS auf **jeder** Tabelle mit Policy, schema-übergreifend |

**Kern-Code:** `src/http.rs` (Body-Guard, Zähler), `src/bin/serve.rs` (Router-Mounting),
`src/workflow.rs` (`decide` mit Runde + Digest), `src/research.rs`, `src/db.rs`,
`src/enrollment.rs`.

**Tests neu/umgebaut:** `body_limit_ordering.rs` (9), `rls_enforced.rs` (3),
`research_api.rs` (Runden-Semantik), `enrollment_finalization.rs` (deployte
6-Argument-Funktion).

---

## 4. Abnahmelauf — Befehle und Ergebnisse

| Prüfung | Ergebnis |
|---|---|
| `cargo test` (mit `MB_OWNER_DATABASE_URL` **und** `MB_API_DATABASE_URL`) | **101 Tests, 0 failed** |
| `cargo clippy --all-targets -- -D warnings` | 0 Befunde |
| `cargo fmt --all -- --check` | sauber |
| `make check` (Workspace) | grün — 85 Agent-Tests, Schemas, 71 Links, Secret-Scan, OpenAPI 3.1.2 |
| Fresh install `0001 → 0013` | bestanden |
| **Upgrade** von `main` (`0001 → 0010`) auf `0013` | bestanden — FORCE RLS aktiv, alter Overload entfernt |
| `slice_c_probe.sql`, `isolation_probe.sql`, `resolver_privileges_probe.sql` | bestanden |
| CI | beide Workflows grün |

---

## 5. Belege für die M1-Invarianten

**Body-Limit vor DB (2A).** `enforce_body_limit` sammelt über `http_body_util::Limited`,
begrenzt auf 65536 — unabhängig von `Content-Length`. Der Beweis zählt
Identitätsauflösungen, nicht Statuscodes:

```
65536 Bytes  → 500 (durchgelassen, 1 Lookup)
65537 Bytes  → 413, 0 Lookups
gestreamt ohne Content-Length → 413, 0 Lookups
```

**Tenant-Isolation (2B).** Als Eigentümer `mb_owner` (kein Superuser): ohne Kontext
**0 Zeilen**, mit Kontext nur der eigene Tenant. `relforcerowsecurity = true` auf allen
Tabellen mit Policy, in **allen** Schemata. Kein Superuser besitzt eine geschützte
Tabelle — die Migration bricht sonst ab.

**Approval-Integrität (2C).** `decide()` nimmt Runde **und** Artefakt-Digest; nur
Entscheidungen, die beide treffen, zählen. Tests: gemischte Digests ergeben keine zwei
Stimmen; zwei Approves aus Runde 1 erfüllen Runde 2 nicht; ein Reject aus Runde 1
blockiert Runde 2 nicht; eine neue Runde ist über den gültigen Übergangspfad erreichbar.

**Enrollment (2D).** Tests rufen ausschließlich `finalize_enrollment_with_challenge`
(6 Argumente) — die Funktion, die der Dienst aufruft. Der ungenutzte 5-Argument-Overload
ist entfernt; die Migration behauptet seine Abwesenheit.

**PUBLIC ACL (2D.5/2D.6).** `REVOKE ALL … FROM PUBLIC` auf `claim_enrollment`,
`set_consent`, `finalize_enrollment_with_challenge` und `record_case_approval`, Grants nur
an die Rollen der tatsächlichen Aufrufpfade. Die Migration prüft `aclexplode` auf
Grantee OID 0 und bricht bei einem Fund ab.

---

## 6. Unabhängiger Review

| | |
|---|---|
| **Typ** | **KI-Agent** (deepseek-v4.1-flash), eigener Kontext, read-only Checkout |
| **Umfang** | kompletter M1-Diff, 18 Dateien, +1289/−153 |
| **Dauer** | 436 s, 43 API-Aufrufe |
| **Urteil** | *"Kein blockierendes Finding"* |

**Blockierende Findings (kritisch/hoch): keine.**

**Das ist ausdrücklich kein menschliches Security-Sign-off** (Gate §3).

Zwei mittlere Befunde habe ich **sofort behoben**, weil sie eine M1-Invariante verletzten
und nicht nur Komfort waren:

1. `audit.case_approval` hatte eine Policy, aber kein FORCE — als Owner wirkungslos
   (Verstoß gegen 2B.1). → Migration 0013.
2. Der RLS-Nachweis lief in CI **nie**, weil `MB_API_DATABASE_URL` fehlte; der Test
   übersprang sich und zählte als bestanden. → CI erweitert.

---

## 7. Zurückgestellter Backlog

| # | Befund | Severity | Ziel |
|---|---|---|---|
| B1 | **Digest ist client-geliefert**, kein serverseitig berechneter Artefakt-Digest. Die Bindung ist String-Gleichheit, nicht Inhaltsbindung | mittel | M2 oder Pre-Production |
| B2 | Reject bindet an exakt dieselbe Zeichenkette; bei nicht-kanonischem Digest wird er still ignoriert | mittel | mit B1 |
| B3 | Kein Reihenfolge-Test für das Body-Limit auf den **Admin**-Routen | mittel | M2 |
| B4 | `open_review_round` erhöht die Runde ohne Nachweis einer Artefaktänderung — ein Analyst kann eine Runde „neu öffnen" und einen Reject verwerfen (auditiert) | mittel | M2 |
| B5 | `mb_api` ist INHERIT-Mitglied aller drei Rollen; ein gestohlener Login erreicht Geräte-, Analysten- und Curator-Fähigkeiten | niedrig | Pre-Production |
| B6 | `mb_incident_write` hat direktes INSERT/UPDATE auf `consent` — Audit-Spur konventionell, nicht erzwungen | niedrig | Pre-Production |
| B7 | `consent_track_history`/`consent_touch_updated_at` sind SECURITY DEFINER **ohne** `SET search_path` | niedrig | M2 |
| B8 | `record_case_approval`-Fehler (Runde 0, leerer Digest) werden zu HTTP 500 statt 409/400 | niedrig | M2 |
| B9 | Cross-Tenant-Guards in `finalize_enrollment_with_challenge` sind unter RLS für die Laufzeitrolle toter Code; der Schutz kommt von Unique-Index + `WHERE tenant_id` | niedrig | M2 |
| B10 | Body wird vor der Identitätsprüfung bis 64 KiB gepuffert — mit dem fehlenden Rate-Limit ein Ressourcenvektor | niedrig | Pre-Production |
| C-15c | Git-History-Secret-Scan | offen | Pre-Production |
| C-15d | Prozess-Log-Scan (stdout/stderr) | offen | Pre-Production |
| — | CRL/OCSP nicht implementiert; Widerruf wirkt beim nächsten Request, Restfenster ≤ 30 s | bekannte Grenze | Pre-Production |
| — | Slice D (öffentlicher Feed), Cursor-Pagination | nicht begonnen | M2+ |

---

## 8. Erklärung

**Kein Deployment. Kein öffentlicher Endpoint. Keine Produktionsfreigabe.**
M1 ist die interne Sicherheits- und Backend-Grundlage, nicht Produktreife.

`mb_api` verwendet ein Platzhalter-Passwort für lokale Läufe; im Betrieb gehört es in
einen Secret-Store.

**M2 wurde nicht begonnen.** Der nächste Auftrag (Linux-Endpoint-Enrollment + Consent
end-to-end) wartet auf die Freigabe dieses Berichts.
