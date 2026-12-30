# Phase 2 release gates

**Stand:** 2026-12-30 · Diese Datei trennt vier Aussagen, die nicht gleichgesetzt
werden dürfen. Jede hat eigene Kriterien.

| Stufe | Bedeutung | Status |
|---|---|---|
| **1. implementiert** | Code existiert, Tests decken die Spezifikation ab | ✅ erfüllt |
| **2. technisch validiert** | Verhalten ist gegen echte Daten und Fehlerfälle belegt | ✅ erfüllt (mit Grenzen) |
| **3. für lokale Nutzung freigegeben** | ein Betreiber darf es auf eigenen Systemen einsetzen | ⛔ **offen** |
| **4. netzwerkweite Verteilung signierter Schutzpakete** | Bundles an fremde Clients | ⛔ **nicht Teil von Phase 2** |

## Stufe 1 — implementiert

| Kriterium | Nachweis | Status |
|---|---|---|
| T-01 … T-16 abgedeckt | `docs/PHASE_2_IMPLEMENTATION.md`, Testtabelle | ✅ |
| bisherige Tests erhalten | 74 → 77 Tests, keine entfernt, drei präzisiert (Epoch, Rocky-Allowlist, 12 statt 11 Findings) | ✅ |
| Build, Formatierung, Clippy | `cargo fmt --check`, `cargo clippy -D warnings`, Release-Build | ✅ |
| OSV korrekt behandelt | Batch ≤1000, Reihenfolge, Pagination, 400/429/5xx sichtbar, Detail-Fetch | ✅ |
| KEV korrekt behandelt | `count == len`, CVE-Format, Dubletten, nur Priorisierungssignal | ✅ |
| Stale markiert | Flag + `data_age_seconds` + Confidence-Abschlag | ✅ |
| Datenschutz | offline Default, `--online` opt-in, `--dry-run`-Vorschau, kein Inventar im Log | ✅ |

## Stufe 2 — technisch validiert

| Kriterium | Nachweis | Status |
|---|---|---|
| keine falschen `not_affected` durch unklare Zuordnung | 5 Zustände, `unknown` bei fehlender Zuordnung, 3 Negativtests im Schema | ✅ |
| reale Distributionsdaten | Rocky 9: 42 echte Pakete, 11 mit exaktem Namensmatch, Vertragstest | ✅ |
| RPM-Grenzen dokumentiert | `docs/RPM_ECOSYSTEM_VALIDATION.md`, AlmaLinux gesperrt | ✅ |
| Ubuntu-Grenzen dokumentiert | `docs/UBUNTU_SOURCE_MAPPING.md`, kein Source-Mapping | ✅ |
| Live-API | Debian-Lauf: `curl 7.88.1-10+deb12u5` → affected, Fix `u10` (stichprobenartig geprüft) | ✅ |
| Collector beendet Nachfahren | Regressionstest `timeout_terminates_the_whole_collector_group`, gegen den alten Stand als fehlschlagend verifiziert | ✅ |

## Stufe 3 — für lokale Nutzung freigegeben: OFFEN

| Kriterium | Status | Grund |
|---|---|---|
| Tests auf **installierten** Debian-/Ubuntu-/Rocky-Systemen | ⛔ offen | kein root, keine VM, kein Container-Runtime auf dieser Maschine (`docs/INSTALLED_DISTRO_VALIDATION.md`) |
| SELinux/AppArmor im enforcing mode | ⛔ offen | kein LSM im Namespace aktiv |
| unabhängiges Review | ⚠️ teilweise | Agenten-Review liegt vor (`docs/REVIEW_REPORT.md`, 12 Befunde, 11 behoben/dokumentiert); **menschliches Review fehlt** |
| Vertragstest gegen Live-API in CI | ⛔ bewusst nicht | CI soll nicht von externen Diensten abhängen |

**Konsequenz:** Der Agent darf auf eigenen Testsystemen benutzt werden, aber die
Ergebnisse sind nicht als Produktionsgrundlage freigegeben. `not_affected` bleibt
eine Datenlage-Aussage, kein Freibrief.

## Stufe 4 — signierte Verteilung: nicht Teil von Phase 2

Signierte Protection Bundles brauchen ein eigenes Trust- und Schlüsselkonzept
(`docs/PHASE_3_ARCHITECTURE.md`, Abschnitt D). Ohne dieses Konzept gibt es keine
Verteilung — auch nicht an „nur ein paar" Clients. Der lokale Abgleich benötigt
sie nicht.

## Was sich durch diesen Auftrag geändert hat

| Änderung | Grund |
|---|---|
| RPM-Collector nutzt `%{EVR}` statt `%{VERSION}-%{RELEASE}` | Epoch ging verloren; drei Pakete der echten Rocky-DB tragen Epoch 1 |
| `Rocky Linux:9` in der Allowlist | 11/11 Treffer mit exaktem Binärnamen-Match, Vertragstest vorhanden |
| Collector startet in eigener Prozessgruppe, Timeout killt die Gruppe | Nachfahren überlebten den Timeout |
| AlmaLinux **nicht** aufgenommen | kein `AlmaLinux:9`-Ökosystem in OSV, Namenskonventionen ungeprüft |

## Prüfbefehle

```bash
cargo test --workspace                                   # 77 Tests
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
python3 scripts/validate_schemas.py                      # inkl. 3 Negativtests
bash tests/linux-behaviour/matrix.sh                     # 13 Fälle / 28 Prüfungen
tests/cross-distro/run.sh                                # 22 Prüfungen (--fetch einmalig)
python3 scripts/check_advisories.py                      # Lockfile gegen OSV
```
