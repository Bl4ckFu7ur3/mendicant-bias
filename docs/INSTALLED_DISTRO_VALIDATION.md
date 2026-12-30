# Validation on installed Linux systems

**Stand:** 2026-12-30 · **Ergebnis: nicht durchgeführt.** Die Blockade ist real
und wird hier dokumentiert statt als bestandener Test behauptet.

## Warum keine echten installierten Systeme getestet wurden

| Voraussetzung | Status auf dieser Maschine |
|---|---|
| KVM-Beschleunigung | vorhanden (`/dev/kvm` existiert) |
| qemu / libvirt / virt-install | **nicht installiert**, Installation bräuchte root |
| Docker-Daemon | **inaktiv**, Start bräuchte root (`systemctl start docker`) |
| Podman | nicht installiert |
| sudo ohne Passwort | **nicht verfügbar** (`sudo -n` schlägt fehl) |
| RAM für eine VM | 15 GiB gesamt, ~4 GiB verfügbar (knapp, aber machbar) |
| Freier Plattenplatz | 82 GB |

Ohne root lässt sich weder ein Container-Runtime starten noch qemu installieren.
Ein statischer qemu-Build mit entpackten Abhängigkeiten wäre möglich, wurde aber
im Rahmen dieses Auftrags nicht durchgeführt — er wäre ein eigener
Arbeitsaufwand mit ungewissem Ergebnis, und ein halb funktionierender VM-Start
wäre kein Test, sondern ein Risiko für falsche Aussagen.

## Was stattdessen geprüft wurde — und wie es einzuordnen ist

Die vier Umgebungsarten sind **nicht gleichwertig**. Reihenfolge von schwach
nach stark:

| Stufe | Was läuft | Was sie beweist | Was sie nicht beweist |
|---|---|---|---|
| **synthetisch** | Stub-Programme in `bubblewrap` (`tests/linux-behaviour/matrix.sh`, 13 Fälle) | Kontrollfluss, Fehlerpfade, Limits, Parser-Verhalten | nichts über echte Binaries |
| **extrahierte Rootfs** | echtes `dpkg-query` 1.23.12 bzw. `rpm` 4.16.1.3, echter Paketindex der Distribution, **synthetischer Installationszustand** (`tests/cross-distro/`, 22 Prüfungen) | Namens-, Versions- und Architektur-Parsing gegen echte Distributionsdaten; Epoch-Verhalten | Trigger, Maintainer-Skripte, Dateilisten, echte Update-Historie |
| **Container** | nicht verfügbar | — | — |
| **echte VM / installiertes System** | **nicht verfügbar** | — | — |

Was ausdrücklich **nicht** geprüft ist:

- SELinux im enforcing mode (kein LSM im Namespace aktiv; auf dem Host ist SELinux
  nicht eingerichtet).
- AppArmor-Profile gegen den Agenten (Ubuntu-Profil nicht getestet).
- Verhalten, wenn `/var/lib/dpkg/status` durch einen echten `dpkg`-Prozess
  gleichzeitig gesperrt ist.
- Reale Paketdatenbanken nach echten Updates (nur `rpm --justdb` und generierte
  dpkg-Status-Dateien).
- Fehlende Berechtigungen auf einem echten System (nur `chmod 000` im Namespace).
- Start unter einem Service-Manager mit eingeschränkten Rechten.

## Was ein echter Test bräuchte

1. Root oder eine vorbereitete VM-Umgebung.
2. Drei Gäste: Debian 12, Ubuntu 24.04 LTS, Rocky Linux 9 — jeweils **installiert**,
   nicht als Live-ISO.
3. Auf jedem System: `apt/dnf update` einmal durchführen, damit echte
   Update-Historie und echte Statusdatenbanken entstehen.
4. Agent als normaler Benutzer und als root ausführen, JSON gegen das Schema
   prüfen, `vuln-check` offline und online laufen lassen.
5. SELinux (Rocky, enforcing) und AppArmor (Ubuntu) aktiv lassen.
6. Ergebnis mit den Werten aus `docs/CROSS_DISTRO_RESULTS.md` vergleichen.

## Konsequenz für den Status

Phase 2 ist **implementiert** und **technisch validiert** (Tests, Vertragstests,
Live-API, extrahierte Rootfs). Es ist **nicht** auf installierten Systemen
validiert und deshalb **nicht für den breiten Einsatz freigegeben**. Die
Unterscheidung steht in `docs/RELEASE_STATUS.md`.

Diese Blockade ist der größte offene Punkt des Projekts. Sie lässt sich nicht
durch mehr Tests im Namespace schließen — nur durch Zugriff auf echte Systeme.
