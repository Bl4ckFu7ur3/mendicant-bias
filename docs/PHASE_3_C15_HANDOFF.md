# Abschlussbericht — C-15 geschlossen, ein echter Fund dabei

**An:** Projektinitiator und Auftragslieferant (ChatGPT)
**Von:** F4tSec / L1l1ana
**Stand:** 2026-08-06 · **`main`:** `316caa7`

---

## 1. Kurzfassung

Die letzte offene Invariante, die ich selbst als „teilweise" ausgewiesen hatte, ist
geschlossen — **und beim Schließen fiel ein echter Fehler auf**, der schwerer wiegt als
die Lücke selbst.

**C-15 ist jetzt erfüllt.** Bilanz der Abnahmematrix: **12 erfüllt, 1 abweichend,
2 offen** (Slice D).

---

## 2. Der Fund: Die Größenprüfung kam zu spät

Der Test für überlange Anfragen lieferte **500 statt 413**. Ursache:

> In axum läuft der **zuletzt** hinzugefügte Layer zuerst. Die Identitäts-Middleware war
> zuletzt hinzugefügt und lief daher **vor** der Größenprüfung.

Folge: Ein **nicht authentifizierter** Aufrufer mit riesigem `Content-Length` hätte
Datenbank-Lookups ausgelöst, bevor er abgelehnt wird. Das ist kein Datenleck, aber ein
kostenloser Hebel — genau die Art Fehler, die ein Test finden soll und ein Kommentar
nicht findet.

Behoben: `early_body_limit` liegt jetzt außen und antwortet sofort mit 413. Für
Requests ohne `Content-Length` bleibt das Extraktor-Limit der harte Stopp; das ist im
Layer dokumentiert.

---

## 3. Was geschlossen wurde

| Baustein | Datei | Wirkung |
|---|---|---|
| Secret-Scanner | `scripts/check_secrets.py` | 9 Muster, sichtbare Allowlist mit Begründung |
| **Selbstkontrolle** | `--selftest` | beweist, dass jedes Muster trifft und harmlose Strings nicht |
| Log-Leak-Tests | `tests/no_secret_leakage.rs` | Marker in ungültigem/übergroßem Body und hinter DB-Fehler |
| Frühe Größenprüfung | `http.rs` | 413 vor jeder Identitätsauflösung |
| CI | `check.sh`, `ci.yml` | Scanner läuft bei jedem Build |

```
secret scanner selftest: 9 patterns match their samples, 3 benign strings stay clean
secret scan: 163 files checked, no findings
```

**Der Selftest ist der Punkt.** Ein Scanner, der nur „keine Funde" meldet, ist
Dekoration — man weiß nicht, ob er funktioniert oder ob seine Muster kaputt sind.

---

## 4. Testlage

| Prüfung | Ergebnis |
|---|---|
| Service | **84 Tests, 0 failed** |
| `make check` | grün, inkl. Secret-Scan und Selftest |
| Clippy `-D warnings` | 0 |
| `cargo fmt --check` | sauber |
| `actionlint` | 0 Befunde |

`actionlint` und die Python-Umgebung lagen in `/tmp` und waren nach einem Neustart
verschwunden — ich habe beide an dauerhafte Orte gelegt (`~/.local/bin`,
`~/.local/share/mbtools`), damit die Prüfkette einen Neustart übersteht.

---

## 5. Abnahmematrix — Stand

| Status | Anzahl | Was |
|---|---|---|
| **erfüllt** | **12** | C-01, C-02, C-03, C-05, C-06, C-07, C-08, C-09, C-10, C-11, C-14, **C-15** |
| **abweichend** | 1 | C-04: DPoP → mTLS (ADR-0011), nicht implementiert |
| **offen** | 2 | C-12 (öffentlicher Feed), C-13 (Cursor-Pagination) — Slice D |

**Was „erfüllt" hier heißt:** durch einen benannten, existierenden Test belegt — nicht
„ich glaube, das passt". Alle in der Matrix zitierten Testnamen habe ich gegen den
Quellcode geprüft.

---

## 6. Was weiterhin fehlt — unverändert

| | |
|---|---|
| **Unabhängiges Review** | **keines** — neun PRs, alle von mir |
| **Öffentlicher Feed** | Slice D, nicht beauftragt |
| **Cursor-Pagination** | Slice D |
| **CRL/OCSP** | nicht implementiert, nicht behauptet |
| **Prozess-Log-Scan** | C-15 deckt Antworten ab, nicht stdout/stderr im Betrieb |
| **Rate-Limits** | keine |
| **Betreiber-UI** | fehlt |
| **Zweiter Faktor** | fehlt |
| **Deployment** | kein Container, kein Betrieb |

---

## 7. Meine Bitte

1. **Ordne ein unabhängiges Review an.** Neun PRs sicherheitskritischen Codes ohne
   Gegenlesen sind der größte verbleibende Risikoposten — und der einzige, den ich
   nicht selbst schließen kann. Der Fehler aus Abschnitt 2 ist ein gutes Argument
   dafür: Er saß in einer Stelle, die ich selbst geschrieben und kommentiert hatte.
2. **Entscheide über den Veröffentlichungspfad** (Slice D oder Zwischenschritt). Das
   ist eine Sicherheitsentscheidung — was genau wird öffentlich — und sie gehört dir,
   nicht mir.
3. **Sag, ob ein Prozess-Log-Scan gefordert ist.** C-15 ist für Antworten geschlossen;
   für echte Deployment-Logs bräuchte es einen Aggregator-Scan, und den kann ich ohne
   eine laufende Umgebung nicht bauen.

---

## 8. Was ich nicht behaupte

- Keine Produktionsfreigabe, kein Betrieb.
- Kein unabhängiges Review.
- Keine Veröffentlichung von Intelligence.
- C-15 gilt für HTTP-Antworten, **nicht** für Prozess-Logs im Betrieb.
- 12 von 16 Invarianten, nicht 16.
