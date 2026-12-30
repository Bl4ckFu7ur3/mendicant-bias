# Ubuntu binary-to-source mapping: Bewertung

**Stand:** 2026-12-30 · Entscheidung: **nicht produktiv einsetzen**. Ubuntu-Hosts
bleiben bei `unknown`, wenn der Binärpaketname nicht direkt in OSV existiert.

## Problem

Ubuntu-Advisories in OSV sind nach **Quellpaketen** indiziert, unsere
installierten Pakete sind **Binärpakete**. `libcurl4` heißt in OSV `curl`,
`libssl3` heißt `openssl`. Ein direkter Namensvergleich findet diese Advisories
nicht — der Agent meldet dann korrekt `unknown`, aber ohne Erkenntnis.

## Offizielle Schnittstelle

`POST https://api.osv.dev/v1experimental/ubuntu/binary-to-source`

```json
{ "ecosystem": "Ubuntu:24.04:LTS", "binary_names": ["libcurl4", "libssl3"] }
```

Antwort (HTTP 200), Reihenfolge entspricht der Anfrage:

```json
{ "results": [ { "source_names": ["curl"] }, { "source_names": ["openssl"] } ] }
```

Quelle: <https://google.github.io/osv.dev/post-v1-ubuntu-binary-to-source/>.
Der Endpunkt nennt sich selbst **experimental** und bittet ausdrücklich um
Feedback zu Fehlern. Maximal 1000 Binärnamen pro Anfrage.

## Live gemessene Eigenschaften

| Prüfung | Beobachtung |
|---|---|
| Mapping funktioniert | `libcurl4 → curl`, `libssl3 → openssl`, `aodh-evaluator → aodh`, `aspnetcore-runtime-8.0 → dotnet8` |
| Abdeckung | 5 von 10 echten Ubuntu-24.04-Binärpaketen hatten ein Mapping (50 %); `acct`, `alsa-base`, `anacron`, `apport-symptoms` **nicht** |
| Kein Mapping | Antwort ist ein leeres Objekt `{}` — nicht unterscheidbar von „Paket unbekannt" oder „Mapping-Datenbank lückenhaft" |
| Falsches Ecosystem | `"Ubuntu:99.99"` liefert **HTTP 200 mit `[{}]`**, keine Fehlermeldung. Ein Tippfehler im Ecosystemnamen sieht wie „kein Mapping" aus |
| Leere Liste | HTTP 400 `binary_names is required` |
| Version | Die Query mit Source-Name und **Binärversion** liefert Treffer (`accountsservice 23.13.9-2ubuntu6` → 2 CVEs), weil Ubuntu Binär- und Quellpakete meist mit identischer Version baut |

## Fehlerfälle, die im Produktionspfad auftreten würden

1. **Versionsdivergenz.** Wo Binär- und Quellversion abweichen (z. B. `dotnet8`
   als Quelle für `aspnetcore-runtime-8.0`), vergleicht der Agent eine
   Binärversion gegen Ranges, die für die Quellversion gelten. Das kann zu
   falschen `not_affected`-Urteilen führen — genau der Fehler, den das Design
   ausschließen soll.
2. **Stille Fehlkonfiguration.** Ein falsch geschriebenes Ecosystem liefert HTTP
   200 und leere Ergebnisse. Ohne zusätzliche Prüfung würde der Agent das als
   „kein Mapping" interpretieren und `unknown` melden — unauffällig falsch.
3. **Lückenhafte Abdeckung.** 50 % in einer Stichprobe bedeutet: Die Hälfte der
   Hosts bliebe ohne Aussage, obwohl Advisories existieren. Das ist kein Fehler,
   aber es macht die Funktion unzuverlässig in der Erwartung.
4. **Abhängigkeit von einem experimentellen Endpunkt.** Verhalten, Grenzen und
   Verfügbarkeit können sich ohne Ankündigung ändern; das ist kein Fundament für
   ein Sicherheitsurteil.

## Datenschutzfolgen

Ein Mapping-Aufruf überträgt zusätzlich **alle Binärpaketnamen** an Google, und
zwar vor jeder Advisory-Abfrage — also auch für Pakete, die am Ende gar kein
Advisory haben. Gegenüber dem heutigen Opt-in (`--online` überträgt Name,
Version, Ecosystem) steigt die übertragene Datenmenge und die Zahl der Anfragen.
Das wäre nur mit eigener Freigabe und Payload-Vorschau vertretbar.

## Testfälle, die eine Freigabe bräuchte

1. Mindestens 50 Binärpakete je Ubuntu-Release gegen das Mapping prüfen, mit
   dokumentierter Abdeckungsquote.
2. Für jedes gemappte Paket prüfen, ob Binär- und Quellversion identisch sind;
   abweichende Fälle dürfen nur `unknown` ergeben.
3. Negativtest: falsches Ecosystem muss erkannt werden (heute nicht möglich —
   der Endpunkt antwortet mit 200).
4. Prüfen, ob die Antwortreihenfolge bei 1000 Namen und bei Sonderfällen
   (`{}` zwischen Treffern) erhalten bleibt.
5. Verhalten bei 429/5xx und bei Änderungen des Antwortformats.

## Entscheidung

**Kein Produktivpfad in Phase 2.** Begründung:

- Der Endpunkt ist als experimentell gekennzeichnet.
- Die Abdeckung in der Stichprobe lag bei 50 %.
- Falsches Ecosystem wird nicht als Fehler signalisiert.
- Die Versionssemantik Binär → Quelle ist nicht durchgängig identisch, was
  falsche `not_affected`-Urteile erzeugen könnte — der Fehler, den die
  Spezifikation ausdrücklich verbietet.

Der Agent fragt weiterhin mit dem **Binärnamen** und meldet `unknown`, wenn OSV
nichts findet. Das ist die konservative, korrekte Variante.

## Was eine spätere Freigabe bräuchte

Einen eigenen Adapter hinter einem expliziten Flag (`--ubuntu-source-mapping`),
mit vorheriger Payload-Vorschau, Abdeckungsprüfung gegen eine Mindestquote,
Versionsgleichheits-Prüfung und einem Vertragstest gegen eingefrorene
Antworten. Bis dahin bleibt der Eintrag in der Allowlist
(`Ubuntu:24.04:LTS`) bestehen, aber ohne Source-Auflösung.

## Reproduktion

```bash
curl -sS -X POST https://api.osv.dev/v1experimental/ubuntu/binary-to-source \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"Ubuntu:24.04:LTS","binary_names":["libcurl4","libssl3","bash"]}'
```
