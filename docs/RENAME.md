# Umbenennung: Mendicant Bias → MESHWARDEN

Dieses Dokument hält fest, **was** umbenannt wurde und — wichtiger — **was bewusst nicht**, mit
Begründung. Eine Umbenennung, die technische Bezeichner mitreißt, bricht Betrieb und Verträge;
eine, die nur das Marketing ändert, ist ehrlich.

**Status des Namens:** MESHWARDEN ist ein **vorläufiger** Produktname. Die Markenrecherche ist
nicht abgeschlossen. Bis dahin gilt er als Arbeitstitel, nicht als Marke.

**Träger:** FatSec UG (haftungsbeschränkt), geplant. **Lizenz:** Apache 2.0, unverändert.

---

## 1. Umbenannt (Produktname)

Der Produktname im Fließtext, in Titeln, Beschreibungen, Meldungen und Metadaten:

| Bereich | Beispiele |
|---|---|
| Einstieg und Rechtliches | `README.md`, `NOTICE`, `SECURITY.md`, `SUPPORT.md`, `CONTRIBUTING.md` |
| Architektur und Konzept | `docs/ARCHITECTURE.md`, `docs/CONCEPT.md`, `docs/DECISIONS.md`, `docs/MASTER_PLAN.md`, `docs/RELEASE_STATUS.md` |
| Schemas | `schemas/*.schema.json` — nur die `description`-Felder |
| Crate-Metadaten | `crates/agent/Cargo.toml`, `services/intelligence-api/Cargo.toml` — nur `description` |
| GitHub-Vorlagen | `.github/ISSUE_TEMPLATE/*.yml` |
| Prüfwerkzeuge | `scripts/check_project.py`, `scripts/validate_schemas.py` — Ausgabetexte |

**32 Dateien**, reine Textänderung am Produktnamen. Keine Zeile Logik.

---

## 2. Bewusst NICHT umbenannt

| Bezeichner | Warum nicht |
|---|---|
| **Repository `mendicant-bias`** | Ein GitHub-Rename ist eine Veröffentlichung mit Folgen (Redirects, Forks, Klone, Links in Berichten). Der Auftrag verbietet eigenmächtige riskante Änderungen; das braucht eine ausdrückliche Freigabe. |
| **Crates `mendicant-agent`, `mendicant-intelligence-api`** | Ändert Build-Pfade, Binary-Namen, CI-Jobs und jede Einbindung. Kein Nutzen für die Produktidentität, erhebliches Risiko. |
| **Binary `mendicant-agent`** | Betriebs-Vertrag: Skripte, Units, Dokumentation verweisen darauf. |
| **Env-Prefix `MB_*`** | Deployment-Vertrag. Ein Betrieb, der `MB_DATABASE_URL` setzt, bricht bei einer Umbenennung — ohne Warnung, weil die Variable einfach leer bleibt. |
| **DB-Rollen `mb_owner`, `mb_api`, `mb_public_read`, `mb_incident_write`, `mb_analyst`, `mb_curator`** | Stehen in Migrationen `0001`–`0031`, die nach der Projektregel **nicht** umgeschrieben werden (bereits angewendet = Umgebungsdrift). |
| **Problem-URIs `https://mendicant-bias.invalid/problems/…`** | Der `type` in `problem+json` ist ein Identifier, den Clients matchen. Ein Wechsel ist ein API-Bruch — genau das, was der Auftrag ausschließen soll. |
| **Docker-Images, Service-Namen** | Betriebs-Vertrag, gleiche Begründung wie der Env-Prefix. |

Die Trennlinie: **Was ein Mensch liest, ist umbenannt. Was ein Programm auflöst, bleibt.** Ein
späterer Wechsel der technischen Bezeichner ist möglich, aber ein eigener Vorgang mit Migration,
Kompatibilitätsfenster und Ankündigung — nicht Teil einer Marketing-Umbenennung.

---

## 3. Was das für die Zukunft bedeutet

Wenn MESHWARDEN den Arbeitstitel-Status verlässt und die Markenrecherche sauber ist, gibt es
zwei sinnvolle nächste Schritte — beide brauchen eine Entscheidung, keine Codeänderung:

1. **Repository umbenennen** (GitHub behält Redirects). Danach alle Berichte-Links prüfen.
2. **Technische Bezeichner migrieren**, falls gewünscht: `MB_*` → `MW_*` mit einer Übergangszeit,
   in der beide gelesen werden; Crates umbenennen mit einem Release, das beide Binaries liefert.
   Das ist ein eigener Auftrag mit eigener Testmatrix.

Bis dahin gilt: Ein Deployment, das heute `MB_DATABASE_URL` setzt und `mendicant-agent` startet,
läuft nach dieser Umbenennung unverändert weiter.
