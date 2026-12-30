# RPM → OSV ecosystem validation: Rocky Linux 9

**Stand:** 2026-12-30 · Grundlage für die Aufnahme von `Rocky Linux:9` in die
produktive Allowlist.

## Fragestellung

OSV führt Rocky Linux als Datenökosystem. Das beweist aber nicht, dass unser
RPM-Paketmapping stimmt. Geprüft wurde deshalb nicht „liefert die API etwas",
sondern: **Listet OSV unsere Binärpaketnamen mit einer Version, die sich mit
unserer NEVRA vergleichen lässt?**

## Vorgehen

1. Echte rpm-Datenbank einer Rocky-Linux-9.5-Rootfs (`rpm -i --justdb` mit 42
   echten BaseOS-Paketen), Ausgabe über
   `rpm -qa --qf '%{NAME}\t%{EVR}\t%{ARCH}'`.
2. Für jedes Paket `POST https://api.osv.dev/v1/query` mit
   `ecosystem: "Rocky Linux:9"` und der installierten EVR.
3. Für jeden Treffer `GET /v1/vulns/{id}` und Prüfung, ob ein `affected`-Eintrag
   existiert, dessen `package.name` **exakt** unserem Binärpaketnamen entspricht
   — nicht `affected[0]`, denn ein RLSA listet alle Binärpakete des Quellpakets.
4. Werkzeug: `scripts/validate_rpm_ecosystem.py` (reproduzierbar, siehe unten).

## Ergebnis: Name-Mapping

| Metrik | Wert |
|---|---|
| geprüfte Pakete | 42 (vollständige Datenbank) |
| Pakete mit OSV-Antwort | 11 |
| davon mit **exaktem** Namensmatch | **11 von 11** |
| Pakete ohne Advisory | 31 |

Zusätzlich belegt der `purl` je Eintrag den Binärnamen:
`pkg:rpm/rocky-linux/dbus-libs?distro=rocky-linux-9&epoch=1`.

Ein erster, naiver Auswertungslauf (nur `affected[0]`) zeigte scheinbar
`dbus-libs → dbus`, `rpm → python3-rpm`, `libcurl → curl` und hätte fast zu
einem falschen Negativ-Urteil über die Zuordnung geführt. Der vollständige
Datensatz enthält für jedes dieser Pakete einen eigenen, namensgleichen Eintrag.
Das ist der Grund, warum das Werkzeug `exact_affected()` verwendet.

## Paketmatrix (20 Pakete)

| Paket | EVR (installiert) | Arch | Advisory | exakter Namensmatch | gefixte Version |
|---|---|---|---|---|---|
| `audit-libs` | `3.1.5-9.el9` | x86_64 | — | — | — |
| `bash` | `5.1.8-9.el9` | x86_64 | — | — | — |
| `bzip2-libs` | `1.0.8-11.el9` | x86_64 | — | — | — |
| `coreutils-single` | `8.32-43.el9` | x86_64 | — | — | — |
| `dbus-libs` | `1:1.12.20-10.el9` | x86_64 | RLSA-2026:113916 | **ja** | `1:1.12.20-10.el9_9.1` |
| `elfutils-libelf` | `0.195-1.el9.rocky.0.1` | x86_64 | — | — | — |
| `file-libs` | `5.39-19.el9` | x86_64 | — | — | — |
| `gdbm-libs` | `1:1.23-1.el9` | x86_64 | — | — | — |
| `glibc` | `2.34-290.el9_9.2` | x86_64 | RLSA-2026:115930 | **ja** | `0:2.34-290.el9_9.3` |
| `glibc-common` | `2.34-290.el9_9.2` | x86_64 | RLSA-2026:115930 | **ja** | `0:2.34-290.el9_9.3` |
| `json-c` | `0.14-11.el9` | x86_64 | — | — | — |
| `krb5-libs` | `1.21.1-10.el9_9.2` | x86_64 | — | — | — |
| `libacl` | `2.4.0-2.el9` | x86_64 | — | — | — |
| `libattr` | `2.6.0-2.el9` | x86_64 | — | — | — |
| `libcap` | `2.48-10.el9_7.1` | x86_64 | — | — | — |
| `libcap-ng` | `0.8.2-7.el9` | x86_64 | — | — | — |
| `libcurl` | `7.76.1-43.el9` | x86_64 | RLSA-2026:100686 | **ja** | `0:7.76.1-44.el9_9.1` |
| `libdb` | `5.3.28-57.el9_6` | x86_64 | — | — | — |
| `libeconf` | `0.4.1-7.el9_8` | x86_64 | — | — | — |
| `libidn2` | `2.3.0-7.el9` | x86_64 | — | — | — |

Vollständige Liste aller 11 Treffer (Rest der 42 Pakete):

| Paket | EVR | Advisory(s) | gefixt |
|---|---|---|---|
| `dbus-libs` | `1:1.12.20-10.el9` | RLSA-2026:113916 | `1:1.12.20-10.el9_9.1` |
| `glibc` | `2.34-290.el9_9.2` | RLSA-2026:115930 | `0:2.34-290.el9_9.3` |
| `glibc-common` | `2.34-290.el9_9.2` | RLSA-2026:115930 | `0:2.34-290.el9_9.3` |
| `libcurl` | `7.76.1-43.el9` | RLSA-2026:100686 | `0:7.76.1-44.el9_9.1` |
| `libmodulemd` | `2.13.0-2.el9` | RLSA-2026:106120 | `0:2.13.0-3.el9_9` |
| `libxml2` | `2.9.13-18.el9_9.1` | RLSA-2026:117416 | `0:2.9.13-18.el9_9.2` |
| `libzstd` | `1.5.5-1.el9` | RLSA-2026:109348 | `0:1.5.5-1.el9_9.1` |
| `rpm` | `4.16.1.3-43.el9_9` | RLSA-2026:111400 | `0:4.16.1.3-45.el9_9` |
| `rpm-libs` | `4.16.1.3-43.el9_9` | RLSA-2026:111400 | `0:4.16.1.3-45.el9_9` |
| `sqlite-libs` | `3.34.1-11.el9_8` | RLSA-2026:104830, RLSA-2026:120656 | `0:3.34.1-12.el9_9` |
| `zstd` | `1.5.5-1.el9` | RLSA-2026:109348 | `0:1.5.5-1.el9_9.1` |

## Epoch — der Befund, der einen Code-Fix erzwang

Die fixierten Versionen tragen **immer** einen Epoch-Präfix (`0:` oder `1:`).
Unser RPM-Collector las `%{VERSION}-%{RELEASE}` und verlor damit den Epoch:

- `dbus-libs` wurde als `1.12.20-10.el9` (Epoch 0) erfasst.
- Gegen `fixed = 1:1.12.20-10.el9_9.1` verglichen heißt das: `0 < 1` → betroffen.
  Zufällig richtig, aber aus dem falschen Grund.
- Bei einem bereits gefixten Paket mit Epoch 1 (`installed = 1:2.0`,
  `fixed = 1:1.5`) ergäbe `2.0 < 1:1.5` → **falsches Positiv**, also ein
  unnötiger Alarm.

Korrektur: `rpm -qa --qf '%{NAME}\t%{EVR}\t%{ARCH}'`. `%{EVR}` setzt den
Epoch-Präfix nur bei Epoch ≠ 0 (mit `%{?EPOCH:...}` geht es nicht — `rpm -qf`
kennt keine Makro-Bedingung). Regressionstest:
`tests::rpm_parser_preserves_the_epoch_from_real_output` gegen die echte
42-Zeilen-Ausgabe (`tests/fixtures/rpm-qa-rocky9.txt`), der drei Pakete mit
Epoch 1 enthält.

## Kontrollfälle

| Art | Fall | Beobachtung |
|---|---|---|
| positiv | `dbus-libs 1:1.12.20-10.el9` gegen `RLSA-2026:113916` | Treffer, namensgleich, Range `introduced=0 → fixed=1:1.12.20-10.el9_9.1` |
| positiv (ohne Epoch-Beteiligung) | `glibc 2.34-290.el9_9.2` | Treffer, `fixed=0:2.34-290.el9_9.3` |
| negativ (Version nach Fix) | Query mit `7.76.1-44.el9_9.1` gegen `RLSA-2026:100686` | kein Treffer — die API prüft die Version, nicht nur den Namen |
| negativ (fremdes Ecosystem) | `bash` gegen `Debian:12` | kein Treffer; ein Rockey-Paket matcht nicht im Debian-Ökosystem |
| negativ (kein Advisory) | `bash 5.1.8-9.el9` in Rocky-Kontext | kein Treffer; 31 der 42 Pakete sind ohne Advisory |

Ein leeres Ergebnis ist **kein** Beweis für Sicherheit. Diese Aussage steht im
Schema (`no_known_match`), in der `rationale` jedes Findings und in
`docs/PHASE_2_IMPLEMENTATION.md`.

## Entscheidung

`Rocky Linux:9` wurde in `distro::ECOSYSTEM_ALLOWLIST` aufgenommen, weil:

1. alle 11 Treffer einen exakten Binärnamen-Match haben (11/11),
2. die Ranges RPM-EVRs mit Epoch sind und unser Vergleich sie korrekt behandelt,
3. der Epoch-Fehler gefunden und behoben wurde, bevor die Zuordnung aktiv wurde,
4. ein Vertragstest mit den echten 42 Paketen und den echten OSV-Datensätzen
   existiert: `pipeline::tests::rocky9_real_data_produces_the_expected_verdicts`
   (12 Findings über 11 Pakete, 31 ohne Treffer, 0 `unknown`).

## Grenzen

- **Kein installiertes System**, sondern eine per `--justdb` befüllte rpmdb aus
  echten Paketen. Keine Trigger, keine Dateilisten, keine echten Updates.
- **Nur Rocky Linux 9.** `Rocky Linux:8` und `:10` sind nicht geprüft.
- **AlmaLinux bleibt gesperrt.** Es gibt kein `AlmaLinux:9`-Ökosystem in OSV
  (HTTP 404 beim Bulk-Export) und die Namenskonventionen wurden nicht geprüft;
  Rocky-Ergebnisse werden nicht blind übertragen.
- Ein `no_known_match` bleibt eine Aussage über die Datenlage, nicht über die
  Sicherheit des Systems.

## Reproduktion

```bash
# echte rpmdb-Ausgabe liegt als Fixture bei
python3 scripts/validate_rpm_ecosystem.py \
    --inventory tests/fixtures/rpm-qa-rocky9.txt \
    --ecosystem "Rocky Linux:9" --limit 42

# Vertragstest ohne Netz gegen die mitgelieferten OSV-Datensätze
cargo test --workspace rocky9_real_data
```
