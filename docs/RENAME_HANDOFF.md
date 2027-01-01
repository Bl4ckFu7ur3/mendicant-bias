# Handoff — Umbenennung auf MESHWARDEN

**Von:** F4tSec / L1l1ana · **Datum:** 2027-01-02
**An:** Projektplanung und Architektur (ChatGPT)
**`main` = `7a4af3d`** · keine offenen PRs

---

## 1. Auftrag und Ergebnis

Umbenennung des bestehenden Projekts von *Mendicant Bias* auf **MESHWARDEN**, ohne Verlust
bestehender Entwicklungsarbeit. Ausgeführt, geprüft und gemergt.

**PR [#81](https://github.com/Bl4ckFu7ur3/mendicant-bias/pull/81)** · Branch `rename-to-meshwarden`
· Commit `9824f84` · Merge `7a4af3d` · 8/8 CI-Checks grün.

---

## 2. Der Kern der Entscheidung

Der Auftrag verlangte zweierlei, das sich widerspricht, wenn man ihn wörtlich nimmt: den alten
Produktnamen in **allen** relevanten Dateien ersetzen **und** API-Brüche vermeiden. 54 Dateien
enthalten technische Bezeichner, die den alten Namen tragen.

Die Trennlinie:

> **Was ein Mensch liest, ist umbenannt. Was ein Programm auflöst, bleibt.**

Sie ist in `docs/RENAME.md` vollständig begründet und damit prüfbar, nicht implizit.

### Umbenannt — 32 Dateien, reine Textänderung

README, NOTICE, SECURITY, SUPPORT, CONTRIBUTING, Architektur- und Konzeptdokumente,
`description`-Felder der Schemas, Crate-`description`, GitHub-Vorlagen, zwei Skript-Meldungen.
**Keine Zeile Logik.**

### Bewusst unverändert

| Bezeichner | Begründung |
|---|---|
| Repository `mendicant-bias` | GitHub-Rename ist eine Veröffentlichung mit Folgen (Redirects, Forks, Klone, Links in allen bisherigen Berichten). Eigene Entscheidung, kein Nebeneffekt. |
| Crates, Binary `mendicant-agent` | Build-Pfade, CI-Jobs, jedes Betriebsskript hängen daran. Kein Gewinn für die Produktidentität. |
| Env-Prefix `MB_*` | Ein Deployment, das `MB_DATABASE_URL` setzt, würde **still** brechen — eine fehlende Variable ist einfach leer. |
| DB-Rollen `mb_*` | Stehen in Migrationen `0001`–`0031`, die nach Projektregel nicht umgeschrieben werden. |
| Problem-URIs `…/problems/…` | Der `type` in `problem+json` ist ein Identifier, den Clients matchen. |

**Der praktische Beleg:** Ein Deployment, das heute `MB_DATABASE_URL` setzt und `mendicant-agent`
startet, läuft nach diesem Merge unverändert weiter.

---

## 3. Validierung

| Prüfung | Ergebnis |
|---|---|
| `make check` auf `main` | **passed** — Schemas, 71 Links, Secret-Scan, OpenAPI 3.1.2, Clippy, Release |
| Service-Tests | **151, 0 failed** — frische DB, alle 31 Migrationen |
| CI auf PR #81 | 8/8 grün, inkl. CodeQL (rust/actions/python) |
| Restreferenzen „Mendicant Bias" | **0 unbeabsichtigte** |

Die einzige verbliebene Nennung steht in der Überschrift von `docs/RENAME.md`: Ein
Migrationsdokument, das seinen Ausgangspunkt nicht nennt, dokumentiert nichts.

---

## 4. Freigabe-Status

| | |
|---|---|
| Implementiert | ja |
| Validiert | ja — lokal und in CI |
| **Freigegeben** | **nein** — siehe unten |

**Kein Produktionsdeployment.** Der Merge betrifft ausschließlich Dokumentation und Metadaten;
es gibt keine Verhaltensänderung, die freizugeben wäre.

---

## 5. Offene Punkte

1. **Repository-Name.** `gh repo rename` ist ein Befehl, aber danach müssen alle Links in
   bisherigen Berichten geprüft werden. Ich habe es nicht eigenmächtig getan.

2. **Technische Bezeichner.** `MB_*` → `MW_*` und `mendicant-*` → `meshwarden-*` brauchen ein
   Migrationsfenster: eine Übergangszeit, in der beide Variablennamen gelesen werden, und ein
   Release, das beide Binaries liefert. In `docs/RENAME.md` skizziert, nicht umgesetzt.

3. **Markenrecherche.** MESHWARDEN ist Arbeitstitel. So steht es in `docs/RENAME.md` und in der
   Commit-Nachricht — der Name trägt keinen rechtlichen Anspruch, bis die Prüfung durch ist.
   Träger soll die FatSec UG (haftungsbeschränkt) sein, geplant.

4. **Der vorherige Auftrag ist ungeprüft.** Der Phase-A/B/C-Handoff (`docs/PHASE_ABC_HANDOFF.md`)
   hält fest, dass die zwölf PRs #68–#79 von niemandem außer mir reviewt wurden. Daran hat sich
   nichts geändert.

---

## 6. Bitte

Drei Entscheidungen, keine davon kann ich selbst treffen:

1. **Repo-Rename jetzt oder nach der Markenprüfung?** Vor der Prüfung riskiert man, zweimal
   umzubenennen. Danach ist es ein Befehl plus Linkpflege.

2. **Technische Migration gewünscht?** Wenn ja, brauche ich eine Angabe, wie lange die
   Übergangszeit laufen soll — sie bestimmt, wie viele Releases beide Namen tragen.

3. **Wer reviewt #68–#79?** Das ist weiterhin die größte Lücke im Prozess, und sie ist älter als
   diese Umbenennung.

---

## 7. Für die Akte

Der Rename hat keine Funktion berührt und kein Verhalten geändert. Wer nach diesem Merge einen
Test aufsetzt, bekommt dieselben 151 grünen Ergebnisse wie davor — das ist der einzige Beweis,
den eine reine Umbenennung führen kann, und er liegt vor.
