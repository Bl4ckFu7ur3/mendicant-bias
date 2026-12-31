# Linux-Client: Enrollment und Identität

Der Agent (`mendicant-agent`) ist standardmäßig ein Inventar-Scanner. Die
Enrollment-Kommandos sind ein eigener Unterbefehl und ändern nichts am Inventarverhalten.

## Zustände

| Zustand | Bedeutung | Darf senden |
|---|---|---|
| `not_enrolled` | kein Schlüssel auf der Platte | nein |
| `invitation_pending` | Einladung bekannt, noch nicht geclaimt | nein |
| `challenge_pending` | Challenge gespeichert, noch nicht signiert | nein |
| `enrolled` | Registrierung abgeschlossen | nein |
| `consent_required` | registriert, aber keine Zustimmung | nein |
| `consent_active` | Übertragung erlaubt | **ja** |
| `consent_withdrawn` | Zustimmung widerrufen | nein |
| `revoked` | vom Betreiber gesperrt, Endzustand | nein |

Nur `consent_active` erlaubt Telemetrie. `enrolled` allein genügt ausdrücklich nicht.

## Ablauf

```bash
# 1. Identität erzeugen - einmalig, wird nie überschrieben
mendicant-agent enroll init

# 2. Einladung einlösen: Secret + Public Key hin, Challenge zurück
mendicant-agent enroll claim \
  --secret "<einladung>" \
  --server https://intake.example.org \
  --ca operator-ca.pem --cert device.pem --key device.key

# 3. Challenge signieren und abschließen
mendicant-agent enroll complete \
  --secret "<einladung>" \
  --server https://intake.example.org \
  --ca operator-ca.pem --cert device.pem --key device.key

# 4. Zustand ansehen (jederzeit, ohne Nebenwirkung)
mendicant-agent enroll status
```

`enroll status` ist bewusst read-only: es erzeugt keinen Schlüssel, claimt nicht und
signiert nicht. Ein Betreiber kann jederzeit fragen, wo ein Gerät steht, ohne es zu
verändern.

## Wo die Dateien liegen

Standard ist `$XDG_CONFIG_HOME/mendicant-bias` (Fallback `~/.config/mendicant-bias`):

| Datei | Inhalt | Rechte |
|---|---|---|
| `identity.key` | Ed25519-Private-Key, base64 | `0600` |
| `state.json` | Zustand, Geräte- und Tenant-ID | `0600` |

Das Verzeichnis wird mit `0700` angelegt. `identity.key` wird mit `O_EXCL` erzeugt: ein
zweites `init` schlägt fehl, statt den Schlüssel zu ersetzen.

**Eine kaputte `identity.key` wird gemeldet, nicht ersetzt.** Eine neue Identität für
dieselbe Maschine zu erzeugen würde das Gerät für den Betreiber unauffindbar machen —
deshalb ist das ein harter Fehler und keine Reparatur.

`state.json` wird atomar geschrieben (temporäre Datei, dann `rename`), damit ein Absturz
mitten im Schreiben keinen halben Zustand hinterlässt. Beim Laden wird der Zustand gegen
sich selbst geprüft: `consent_active` ohne Version, `enrolled` ohne IDs oder
`challenge_pending` ohne Challenge werden abgelehnt statt geraten.

## Transport

Die Verbindung ist mTLS mit drei Dateien:

* `--ca` — die Betreiber-CA, die das Dienst-Zertifikat signiert hat,
* `--cert` — die Gerätezertifikatskette,
* `--key` — der private Schlüssel des Zertifikats.

Der System-Trust-Store wird **nicht** konsultiert: ein Gerät spricht mit seinem Dienst,
nicht mit allem, was die Plattform zufällig vertraut. Eine Basis-URL ohne `https://` wird
abgelehnt, bevor TLS-Material angefasst wird.

Der Geräteschlüssel (`identity.key`) ist etwas anderes als der Zertifikatsschlüssel
(`--key`): das Zertifikat kann erneuert werden, die Geräteidentität bleibt. Beim
Enrollment beweist das Gerät den Besitz von beidem — das Zertifikat im Handshake, den
Geräteschlüssel über die signierte Challenge.

## Was der Client nicht tut

* Er erzeugt keine zweite Identität und überschreibt keine bestehende.
* Er sendet nichts, solange nicht `consent_active` gilt.
* Er sendet keine Telemetrie über Klartext.
* Er führt keinen Schlüssel aus einer Datei aus, die er nicht selbst angelegt hat.
