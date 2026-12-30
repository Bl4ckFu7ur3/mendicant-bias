# Unabhängiges Review — Phase 2

**Datum:** 2026-12-30 · **Basis-Commit:** `3ea358c` (Branch
`validation/phase-2-release-gates`)
**Methode:** Review durch einen separaten Agenten mit anderem Modell
(`deepseek-v4.1-flash`), ohne Vorkenntnis meiner eigenen Analyse und ohne
Schreibzugriff auf das Repository. Der Reviewer durfte `cargo test`,
`cargo clippy`, `grep` und Dateien lesen.

**Wichtig:** Das ist ein **Agenten-Review, kein menschliches Review.** Es erfüllt
die Anforderung „zweite, unabhängige Instanz" nur teilweise. Für die Freigabe
Stufe 3 (lokale Nutzung) bleibt ein menschliches Review erforderlich — der Punkt
ist in `docs/PHASE_2_RELEASE_GATES.md` weiterhin offen.

## Ergebnis

12 Befunde: 4 × medium, 4 × low, 4 × info. **Kein critical, kein high.**
Der Reviewer hat 16 Bereiche ausdrücklich geprüft und für korrekt befunden,
darunter Command-Injection-Freiheit, Collector-Umgebung, Prozessgruppen-Kill,
Ressourcen-Schranken, Pfad-Traversal, Opt-in-Netzwerk, Verdict-Invarianten und
Cache-Integrität.

## Befunde und Behandlung

| # | Schwere | Befund | Behandlung |
|---|---|---|---|
| 1 | medium | `saw_a_range` über alle `affected`-Blöcke geteilt: ein Record mit Range-Block und versions-Block lieferte je nach JSON-Reihenfolge `not_affected` statt `affected` | **behoben** — Flag pro Block, plus `advisory_block_without_version_data` wenn ein Block keine Daten hat; Test `mixed_blocks_are_order_independent` prüft beide Reihenfolgen |
| 2 | medium | `warning`/`truncated` des Inventars wurden im `vuln-check` verworfen: fehlgeschlagenes `dpkg-query` ergab einen leeren Report mit Exit 0 | **behoben** — `inventory_warning`/`inventory_truncated` im Report, alle Findings werden `unknown` (`inventory_unavailable`), Exit-Code 4; Test `inventory_warning_lifts_every_verdict_to_unknown` |
| 3 | medium | Index- und KEV-Cache ignorierten die Freshness: alter Index lieferte `no_known_match` mit `stale: false` | **behoben** — stale Index → `unknown` (`cached_index_stale`), KEV-Staleness als `kev_stale` im Report; Test `stale_query_index_yields_unknown` |
| 4 | medium | `--refresh` wurde geparst, aber nie ausgewertet | **behoben** — Cache wird bei `--refresh` übersprungen; `--refresh` ohne `--online` bricht mit Fehler ab |
| 5 | low | „neuester" Cache-Eintrag wurde lexikografisch bestimmt (999 schlug 1000); Präfix-Match traf fremde Keys | **behoben** — Auswahl über den Zeitstempel, exakter Key-Match über SHA-256-Dateinamen; Tests `newest_record_is_chosen_by_timestamp`, `keys_do_not_collide_by_prefix` |
| 6 | low | dpkg-Revision `None` < `Some(0)`, obwohl dpkg `1.0` und `1.0-0` als gleich behandelt | **behoben** und **gegen echtes dpkg 1.23 verifiziert** (`dpkg --compare-versions` → EQUAL); Test `dpkg_missing_revision_equals_zero_revision` |
| 7 | low | Cache-Dateinamen enthielten Paketnamen und Versionen (world-readable), `sanitize` faltete `:` und `_` | **behoben** — Dateinamen sind SHA-256 des Keys, Verzeichnis 0700 und Dateien 0600; Test `cache_file_names_do_not_reveal_the_key` |
| 8 | low | Nur `db:Status-Status == installed` wird erfasst; `unpacked`/`half-configured` (Dateien liegen auf der Platte) fehlen | **dokumentiert, bewusst offen** — Phase 1 erfasst den von dpkg gemeldeten Status; eine Aufnahme dieser Zustände ändert die Inventar-Semantik und braucht einen eigenen Test (siehe „Offen") |
| 9 | info | Redirects wurden verfolgt; die vom Server gelieferte `id` wurde nicht gegen die angefragte geprüft | **behoben** — `max_redirects(0)`, `fetch_vulnerability` verwirft Records mit fremder id |
| 10 | info | Begründung „not cached and online mode is off" erschien auch im Online-Modus | **behoben** — Text hängt jetzt am Modus |
| 11 | info | `vuln-check` endete immer mit Exit 0 | **teilweise behoben** — Exit 4 bei Inventarfehler; die feinere Unterscheidung (3 = affected) ist bewusst nicht eingeführt, weil sie Automatisierung zu einer Sicherheitszusage verleiten würde |
| 12 | info | `dtolnay/rust-toolchain@stable` ist nicht SHA-gepinnt | **bewusst so** — der Ref *ist* der Toolchain-Selektor; ein SHA-Pin würde die Auswahl aus `rust-toolchain.toml` aushebeln. In `ci.yml` kommentiert |

## Was der Reviewer geprüft und korrekt befunden hat (Auszug)

- Kein Shell-Aufruf, feste absolute Pfade, Argumente nie aus Nutzereingaben
- Collector-Umgebung geleert, feste Locale, stdin/stderr auf null
- Prozessgruppe + `kill(-pgid)` erreicht Enkel; Reader-Thread wird bei Timeout
  bewusst verworfen
- Schranken: 32 MiB Collector-Output, 8 MiB je Cache-Eintrag, 64 MiB HTTP-Body,
  1000 Queries pro Batch, 32 Seiten je Query, 3 Retries mit gedeckeltem Backoff
- Pfad-Traversal: Subverzeichnisse hart kodiert, Keys gehasht
- Verdict-Invarianten: leere Antwort ≠ `not_affected`, fehlender Cache offline →
  `unknown`, fehlgeschlagener Batch → `unknown`
- Cache-Atomarität: Temp-Datei + fsync + rename, SHA-256-Verifikation
- Genau ein `unsafe`-Block (POSIX `kill`) mit Safety-Kommentar

## Grenzen dieses Reviews

Der Reviewer konnte nicht differenziell gegen `dpkg`/`rpm` prüfen (keine Binaries
auf dem Host) und hat keine Live-API-Aufrufe gemacht — beides habe ich selbst
nachgeholt (Review-Befund 6 gegen echtes dpkg, RPM/Epoch gegen echte Daten). Die
Befunde 1, 5 und 6 hat der Reviewer in einer Kopie außerhalb des Repos
reproduziert, alle übrigen sind Codearbeit ohne Laufzeitbeweis.

Nicht abgedeckt: dynamisches Testen der Online-Pfade gegen den echten Dienst,
LSM-Policies, installierte Systeme, Abhängigkeitsaudit über
`scripts/check_advisories.py` hinaus, Historie/Release-Artefakte.

## Offen aus diesem Review

1. dpkg-Zustände `unpacked`/`half-configured`: aufnehmen oder bewusst
   ausschließen — braucht eine Designentscheidung, keine stille Änderung.
2. Feinere Exit-Codes für Automatisierung (3 = affected) — bisher abgelehnt,
   weil ein Exit-Code schnell als Sicherheitszusage gelesen wird.
3. Menschliches Review steht weiterhin aus.
