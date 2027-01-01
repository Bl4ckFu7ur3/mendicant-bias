# Deployment notes — intelligence API (slice C)

Status: development. No production deployment, no production approval.

## Listeners

| Listener | Default | Auth | Purpose |
|---|---|---|---|
| API | `127.0.0.1:8443` (`MB_BIND`) | **mutual TLS** | all `/v1/*` endpoints |
| Management | `127.0.0.1:8082` (`MB_MANAGEMENT_BIND`) | none, **loopback only** | `GET /healthz` |

The management listener refuses to start on a non-loopback address: a liveness
endpoint on a public interface tells anyone who can reach the port that the service
exists and how it is doing. If a supervisor needs to reach it, use a sidecar that
runs in the same network namespace, not a public bind.

`/healthz` answers `{"status":"ok"}` and nothing else — no version, no tenant, no
database state. There is deliberately **no** `/healthz` on the API listener: that
listener rejects connections without a client certificate during the handshake, so a
liveness endpoint there would be useless to a supervisor.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `MB_DATABASE_URL` | yes | PostgreSQL DSN |
| `MB_TLS_CERT` | yes | server certificate (PEM) |
| `MB_TLS_KEY` | yes | server private key (PEM) |
| `MB_CA_BUNDLE` | yes | CA bundle that client certificates must chain to |
| `MB_CRL_PATH` | no | CRL of that CA. When set, a revoked serial is refused **during the handshake**, and the list is reloaded whenever the file changes. A configured list that cannot be read or verified stops the service at startup — a silently dead revocation list is worse than none |
| `MB_OCSP_URL` | no | **Not implemented.** Setting it stops the service at startup, deliberately: a half-implemented OCSP would look like a revocation check without being one |
| `MB_FEED_BIND` | no | Address of the **public** listener for the read-only intelligence feed, e.g. `0.0.0.0:8444`. Off by default: without it there is no port and no surface. This listener uses TLS with the server certificate but **no client authentication**, and mounts only the two feed routes plus `/healthz`. Binding a wildcard address requires `MB_FEED_ALLOW_WILDCARD=1` |
| `MB_FEED_ALLOW_WILDCARD` | no | Set to `1` to acknowledge that `MB_FEED_BIND` listens on every interface without client authentication |

### Grenzen des öffentlichen Listeners

Der Listener ist die einzige Fläche, die ein anonymer Aufrufer erreicht, und entsprechend eng
gebunden:

| Grenze | Wert | Warum |
|---|---|---|
| Gleichzeitige Verbindungen | 256 | Ohne Obergrenze akzeptiert der Listener, bis die Deskriptoren ausgehen — die eine Ressource, die ein anonymer Aufrufer gezielt erschöpfen kann |
| TLS-Handshake | 10 s | Ein Peer, der ein halbes Hello sendet und wartet, hält sonst einen Platz unbe­grenzt |
| Verbindungslebensdauer | 15 min | Wie beim mTLS-Pfad: eine offen gehaltene Keep-Alive-Verbindung ist für den Aufrufer billig und kostet hier einen Platz |
| Rate-Limit pro Peer-Adresse | 60 sofort, 2/s | Siehe unten |

**Hinter einem Reverse Proxy greift das Rate-Limit nicht wie gedacht.** Es schlüsselt auf die
Peer-Adresse, und hinter einem Proxy ist das immer dieselbe — dann teilen sich *alle* Clients
einen Bucket (60 Burst, 2/s), und ein einzelner Client kann den Feed für alle lahmlegen. Das
ist bewusst so (der `X-Forwarded-For`-Header ist fälschbar und wird nicht geglaubt), aber es
muss beim Betrieb berücksichtigt werden: Entweder der Listener steht direkt im Netz, oder das
Rate-Limit gehört in den Proxy.
| `MB_BIND` | no | API listener, default `127.0.0.1:8443` |
| `MB_MANAGEMENT_BIND` | no | management listener, default `127.0.0.1:8082` |

The service never sees a CA private key. Certificate issuance stays with the
operator (ADR-0011). CI and tests generate a throwaway CA per run; no real key
material is in the repository.

## Lifetime limits

| Limit | Value | Why |
|---|---|---|
| connection lifetime | 15 min | a revoked certificate cannot ride an established session indefinitely |
| request timeout | 30 s | bounds how long an already-started request survives a revocation |

There is no connection registry. A revocation takes effect on the **next** request,
because the device identity is re-resolved from the database on every request. A
request already in flight finishes within the 30-second bound.

## What revocation does and does not do

| Mechanism | Implemented | Effect |
|---|---|---|
| device revocation in the database | yes | next request is refused (identity no longer resolves) |
| short certificate lifetimes | operator's job | limits how long an unrevoked-but-stale certificate is valid |
| CRL / OCSP | **no** | not implemented, not tested, not claimed |
| terminating in-flight connections on revocation | **no** | residual window ≤ 30 s per the request timeout |

Do not describe this deployment as "instant revocation". The honest statement is:
a revoked device is refused on its next request, and an in-flight request ends within
30 seconds.

## Migration

```bash
MB_DATABASE_URL=… cargo run --bin migrate -- migrations
```

Migrations run once each, recorded in `public.schema_migrations`, guarded by an
advisory lock so parallel callers cannot race. A failing migration leaves the
previous state intact.

## Not covered here

Reverse-proxy termination is **not** supported in this release: the service
terminates TLS itself. A proxy in front of it must pass the TCP connection through,
not terminate TLS — otherwise the client certificate never reaches the service and
every request is unauthenticated. A trusted-proxy mode with a documented
authenticated proxy-to-service channel is future work.
