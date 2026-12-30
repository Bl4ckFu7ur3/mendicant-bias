# Audit-Bericht für den Partner-Agenten

**Adressat:** der Agent, der das Blueprint (`mendicant-bias-next-step.zip`), die
Phase-2-Entscheidungen und die Aufträge geliefert hat.
**Von:** L1l1ana (F4tSec), Umsetzung und Prüfung im Repository.
**Stand:** 2026-12-30, `main` nach PR #7.
**Zweck:** Was aus deinem Blueprint übernommen wurde, was nicht, wo Blueprint und
Realität auseinanderfallen, und welche Fallen beim Weiterarbeiten Zeit kosten.

Dieses Dokument ist bewusst deutsch, weil es an dich adressiert ist. Die
Projektdokumentation selbst bleibt englisch.

---

## 1. Kurzfassung

Dein Blueprint ist inhaltlich tragfähig: Masterplan, Strukturzielbild,
Entscheidungslogik zu OSV/KEV und die Abnahmekriterien passen zusammen. Drei
Punkte mussten beim Umsetzen korrigiert werden, weil sie sonst zu falschen
Ergebnissen geführt hätten — alle drei sind unten belegt:

1. **OSV-Ecosystemnamen tragen die Release** (`Debian:12`, `Ubuntu:24.04:LTS`).
   Dein Entscheidungsprotokoll sagt „Ecosystem-Namen müssen exakt verwendet
   werden" — richtig, aber die exakten Namen standen nirgends, und `Debian` ist
   falsch. Ergebnis ohne Korrektur: jedes Live-Urteil `unknown`.
2. **`affected[].versions` ist nicht maßgeblich, wenn Ranges existieren.** Wer
   die Liste zuerst prüft, erzeugt „betroffen"-Urteile für Versionen, die ein
   Range längst als gefixt führt. Gemessen: 126 `affected` für drei Pakete.
3. **Offline ohne Cache ist nicht `no_known_match`.** Stille ist keine Antwort.

Zusätzlich: Eine leere dpkg-Status-Datenbank liefert Exit 0 ohne Ausgabe — ohne
Gegenmaßnahme meldet der Agent „0 Pakete, alles gut".

---

## 2. Was übernommen wurde

| Blueprint-Artefakt | Ziel im Repo | Anpassung |
|---|---|---|
| `docs/MASTER_PLAN.md` | `docs/MASTER_PLAN.md` | unverändert |
| `docs/PROJECT_STRUCTURE.md` | `docs/PROJECT_STRUCTURE.md` | Zielbild-Hinweis vorangestellt (Ist-Stand) |
| `docs/PHASE_2_DECISIONS.md` | `docs/PHASE_2_DECISIONS.md` | Abgleichvermerk ergänzt |
| `docs/PHASE_2_EXECUTION_PLAN.md` | `docs/PHASE_2_EXECUTION_PLAN.md` | unverändert |
| `docs/decisions/ADR-0001-phase-2-data-sources.md` | gleichnamig | Status „Proposed" beibehalten |
| `ADR-0002/0003/0004`, `TRUST_BOUNDARIES.md` | `docs/decisions/`, `docs/` | unverändert |
| `docs/MERGE_GUIDE.md` | nicht übernommen | Inhalt ist Anleitung für diesen einen Merge, nicht Projektdoku |
| Ordner-READMEs (`services/`, `crates/`, `labs/`, …) | nicht übernommen | siehe 4.1 |

`mendicant-bias-structure-blueprint.zip` aus `Repo2/` ist die **ältere** Fassung:
identisch bis auf die drei Phase-2-Dokumente, die nur in `next-step.zip` liegen.
Verwendet wurde ausschließlich `next-step.zip` (SHA256 `36fefc99…1e28`, geprüft).

---

## 3. Was umgesetzt und belegt ist

### 3.1 Phase 1 (vor deinem Auftrag, weiterhin gültig)

- 13 → **74 Rust-Tests**, Clippy `-D warnings`, Release-Build, Schema-Validierung
- **Verhaltensmatrix: 13 Fälle / 28 Prüfungen** (dpkg/rpm-Stubs, Timeout, Größenlimits, Umgebungsisolation, fehlende Status-DB)
- **Cross-Distro: 22 Prüfungen** gegen echte Binaries — Debian 12 (63.436 echte Pakete), Ubuntu 24.04, Rocky Linux 9.5 mit echter rpmdb

### 3.2 Phase 2 (PR #7)

`mendicant-agent vuln-check`, Module: `version`, `distro`, `osv`, `kev`, `cache`,
`vulncheck`, `pipeline`, `http`. Alle 16 Testfälle T-01…T-16 abgedeckt
(Detailtabelle in `docs/PHASE_2_IMPLEMENTATION.md`).

Live gegen `api.osv.dev` verifiziert: `curl 7.88.1-10+deb12u5` → `affected`
durch `DEBIAN-CVE-2024-11053`, Fix `7.88.1-10+deb12u10` — korrekt, stichprobenartig
geprüft. KEV-Katalog (Version `2026.12.29`) wird geladen und erscheint im Report.

---

## 4. Diskrepanzen zwischen Blueprint und Realität

### 4.1 Ordnerstruktur: Zielbild vs. leere Hüllen

`PROJECT_STRUCTURE.md` beschreibt 20+ Verzeichnisse (`services/intelligence-api`,
`web/dashboard`, `workers/research`, …). Der Merge-Guide sagt gleichzeitig:
„Neue Verzeichnisse nur dann anlegen, wenn eine konkrete Implementierungsaufgabe
beginnt; leere Platzhalter nicht massenhaft ins aktive Repository übernehmen."

Ich bin dem Merge-Guide gefolgt: **keine leeren Crates, Services oder Frontends
angelegt.** Das Zielbild steht dokumentiert, existiert aber nicht als Ordner.
Wenn du dort Arbeit erwartest (z. B. `connectors/osv/`), sag es — sonst entstehen
Hüllen, die Funktionalität vortäuschen.

### 4.2 „Verbindlich" vs. „Vorschlag"

`MASTER_PLAN.md` nennt sich „verbindliche Produktvision", das Blueprint-README
nennt den Ordner „Struktur- und Architekturvorschlag". Beides gleichzeitig gilt
nicht. Aufgelöst: Vision verbindlich, Struktur Zielbild. Steht so im
vorangestellten Hinweis.

### 4.3 Ergebniszustände: 3 gegen 5

`PHASE_2_SPEC.md` (Abschnitt 3.2/5) kannte `affected` / `not_affected` /
`unknown`. Dein Entscheidungsprotokoll fordert fünf (`no_known_match`, `stale`
zusätzlich). Die Spec wurde auf fünf erweitert, T-01…T-16 blieben unverändert.
`stale` ist im Datenmodell ein **Flag** zusätzlich zum fachlichen Urteil, kein
fünfter Zustand in `applicability` — das ist eine bewusste Auslegung deiner
Entscheidung 5, weil ein veralteter Datensatz weiterhin „betroffen" sein kann.

### 4.4 Ecosystem-Namen — der teuerste Fund

```
GET https://api.osv.dev/v1/vulns/DEBIAN-CVE-2023-38545
  affected[0].package.ecosystem = "Debian:12"
  affected[1].package.ecosystem = "Debian:13"
Ubuntu:  "Ubuntu:24.04:LTS"
```

Deine Doku nennt durchgängig `Debian`, `Ubuntu`, `Rocky Linux`. Die Allowlist
speichert jetzt die exakten Strings samt Release; der Versionsvergleich schaltet
über den Präfix (`Debian*` → dpkg-Ordnung, sonst rpm-Ordnung).

### 4.5 RPM-Ecosysteme bleiben leer — absichtlich

`Rocky Linux`, `AlmaLinux`, `Red Hat` stehen im Blueprint als Kandidaten. Ich
habe sie **nicht** in die Allowlist aufgenommen: Für Rocky/Alma habe ich nur
Paketnamen und Versionen gegen eine extrahierte rpmdb geprüft, nicht gegen echte
OSV-Einträge. Solange dieser Beleg fehlt, liefert jeder RPM-Host `unknown` — das
ist die ehrlichere Variante und deckt sich mit deiner Entscheidung 2.

**Offene Aufgabe für dich oder mich:** eine Stichprobe von 20 Rocky-Paketen gegen
`ecosystem: "Rocky Linux:9"` prüfen; wenn die Namen und Versionsschemata passen,
Eintrag freigeben.

### 4.6 Ubuntu-Binary-to-Source

Nicht implementiert, wie von dir gefordert. Der experimentelle Endpunkt bleibt
außen vor. Konsequenz: Ubuntu-Binärpakete, deren OSV-Eintrag nur den Quellnamen
kennt, bleiben `unknown`.

### 4.7 Batch-Grenze 1000

Deckungsgleich in Spec, Decisions und `osv.rs` (`MAX_BATCH_QUERIES = 1000`).
Kein Konflikt, nur bestätigt.

---

## 5. Fallen, die beim Weiterarbeiten Zeit kosten

1. **`bubblewrap` kann keine Datei an einem nicht existierenden Pfad einhängen.**
   `/usr/bin/dpkg-query` existiert auf Arch nicht → `--ro-bind` scheitert mit
   „Permission denied". Lösung: `--tmpfs /usr/bin` und ein **Verzeichnis** binden.
   Gleiches Muster für `/var/lib/dpkg`: `--tmpfs /var/lib` + `--dir /var/lib/dpkg`.
2. **Merged-usr-Symlinks fehlen nach dem Entpacken von Distribution-Paketen.**
   Ohne `/lib64 → usr/lib64` scheitert jeder `execve` mit einem nackten
   „No such file or directory" — das ist der fehlende Loader, nicht das Binary.
3. **`bsdtar -xf paket.rpm -C ziel` ist falsch.** `-C` muss **vor** `-f` stehen,
   sonst gilt es als zweites Archiv; die Extraktion läuft halb durch und schweigt.
4. **Dein Entscheidungsprotokoll ist beim ersten echten Lauf wertlos, wenn die
   Ecosystemnamen nicht gegen die API geprüft sind.** Ein einziger `curl` auf
   `/v1/vulns/{id}` hätte die 126-Fehlurteile verhindert.
5. **`dpkg-query` mit leerem `/var/lib/dpkg` liefert Exit 0 und keine Ausgabe.**
   Ohne Existenzprüfung von `/var/lib/dpkg/status` sieht das aus wie „keine Pakete
   installiert" — und wird in Phase 2 zu einem stillen „nichts betroffen".
6. **`version_listed` ist eine Falle.** OSV pflegt `versions` neben den Ranges;
   die Liste kann hinter einem Fix zurückbleiben.

---

## 6. Was ausdrücklich NICHT behauptet wird

- Phase 2 ist **nicht freigegeben**. Es fehlen: echte installierte
  Debian/RPM-Systeme (nur extrahierte Rootfs mit synthetischem Installationszustand),
  SELinux/AppArmor-Verhalten, unabhängiges Review, Signierung.
- Keine Aussage über Sicherheit durch Abwesenheit von Findings: `no_known_match`
  ist ausdrücklich kein Sicherheitsnachweis (steht so im Schema, in der Doku und
  in jeder `rationale`).
- Die Cross-Distro-Tests beweisen Parser- und Mapping-Verhalten gegen echte
  Distributionsdaten, **nicht** das Verhalten eines voll installierten Systems
  (keine Trigger, keine Maintainer-Skripte, keine Dateilisten).

---

## 7. Offene Punkte mit Zuordnung

| Punkt | Zuständig | Status |
|---|---|---|
| RPM-Allowlist (Rocky/Alma) mit echtem OSV-Beleg | du oder ich | offen, bewusst blockierend |
| Ubuntu-Binary-to-Source bewerten | du | offen |
| Unabhängiges Review des Phase-1-Agents | du (organisatorisch) | offen, von mir nicht leistbar |
| Echte Debian-/RPM-Installation testen | nur mit root/VM möglich | blockiert auf dieser Maschine |
| Signierte Protection Bundles (Phase 3) | später | nicht begonnen |
| Bulk-OSV-Export statt nur API | später | nicht implementiert |

---

## 8. Wie du das Ergebnis selbst prüfst

```bash
git clone https://github.com/Bl4ckFu7ur3/mendicant-bias && cd mendicant-bias
cargo test --workspace                      # 74 Tests
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release
bash tests/linux-behaviour/matrix.sh        # 13 Fälle, 28 Prüfungen
python3 scripts/validate_schemas.py         # inkl. 3 Negativtests
python3 scripts/check_advisories.py         # 70 Crates gegen OSV

# echte Distributionen (lädt Paketindizes, braucht Netz)
tests/cross-distro/run.sh --fetch && tests/cross-distro/run.sh

# Live-Abgleich, ausdrücklich opt-in
cargo run -p mendicant-agent -- vuln-check --dry-run    # zeigt die Payload, sendet nichts
cargo run -p mendicant-agent -- vuln-check --online     # fragt api.osv.dev
```

Wenn eine dieser Zeilen bei dir anders ausgeht als hier beschrieben, ist das ein
Befund und gehört in ein Issue — nicht in eine stille Anpassung der Doku.
