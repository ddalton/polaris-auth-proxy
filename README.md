# polaris-auth-proxy

A tiny **auth-injecting reverse proxy**. It sits behind a gateway that already authenticates the
caller with one scheme (e.g. the AWC/Knox JWT that plore carries, validated by the istio gateway in
front of this proxy) and forwards to an **upstream that requires a different auth** — obtaining and
injecting an **OAuth2 `client_credentials`** bearer token for that upstream.

Built for **plore → Apache Polaris** (Polaris runs its own OAuth2 and can't be pointed at Knox
because its config is owned by an operator with no external-auth knob), but it's **config-driven**:
one instance proxies one upstream / one credential. Add more upstreams by running more instances.

## What it does per request
1. Drops the inbound `Authorization` (the gateway already validated it).
2. Mints (and caches until ~60s before expiry) a token via the OAuth2 client-credentials grant at `TOKEN_URL`.
3. Injects `Authorization: Bearer <token>` and forwards method/path/query/body verbatim to `UPSTREAM_URL`.
4. Streams the upstream response back (minus hop-by-hop headers).

It **validates nothing itself** — inbound auth is the gateway's job (Knox ext-authz).

## Config (env)
| Var | Required | Example |
|---|---|---|
| `UPSTREAM_URL` | yes | `http://cai3-exp-polaris.cai3-exp-polaris:8181` |
| `TOKEN_URL` | yes | `http://cai3-exp-polaris.cai3-exp-polaris:8181/api/catalog/v1/oauth/tokens` |
| `CLIENT_ID` | yes | `root` |
| `CLIENT_SECRET` | yes | (Polaris bootstrap credential) |
| `SCOPE` | no | `PRINCIPAL_ROLE:ALL` |
| `LISTEN_ADDR` | no | `0.0.0.0:8080` |

## Build
```bash
cargo build --release
docker buildx build --platform linux/amd64 -t <registry>/polaris-auth-proxy:0.1.0-amd64 --push .
```

## Notes
- TLS to the upstream is not verified (`danger_accept_invalid_certs`) so an HTTPS upstream with an
  internal-CA cert works without bundling the CA; in-cluster HTTP needs no TLS anyway.
- Runs as a non-root user; single-upstream by design (run one per upstream/auth pair).
