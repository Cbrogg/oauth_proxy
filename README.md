# litellm-oauth-facade

> [Русская версия](README_RUS.md)

A narrow **OAuth facade** in front of **LiteLLM** (default) and any other **Streamable HTTP MCP endpoint** for connecting ChatGPT Apps to MCP toolsets.

ChatGPT requires an OAuth **Resource Server** (metadata + a Bearer token from the Authorization Server). The upstream MCP server (LiteLLM or any MCP endpoint) accepts its own auth — a Virtual Key in a header for LiteLLM, or an API key / the caller's token for a generic endpoint. The facade closes this gap:

1. Serves the OAuth metadata (discovery, protected-resource) for ChatGPT.
2. Validates the JWT from the Authorization Server and resolves the user via `userinfo`.
3. Lets **only** whitelisted users from the config (`users`) through; everyone else gets `403`, and the request never reaches the upstream.
4. Strips the caller's token, injects **per-user** headers (Virtual Key for LiteLLM, or an API key for a generic endpoint) and proxies to the upstream. Per-toolset `forward_access_token` instead passes the validated token through.

This is **not** a general-purpose OAuth/MCP proxy: the facade is **not** an Authorization Server, an MCP server, a tool registry, and does not issue JWTs. It validates OAuth (Pocket ID) and proxies to the Streamable HTTP MCP endpoint each toolset points at — LiteLLM by default, or any other server.

```
ChatGPT
  → OAuth metadata on the facade (RS)
  → login/token on the Pocket ID domain
  → MCP requests to the facade with a Pocket ID access token
       ↓ crypto-validate JWT → aud (client_id) → lookup by sub
       ↓ sub not in users → 403 (stop, upstream untouched)
       ↓ present → strip Authorization → inject the user's headers
       ↓ (or forward_access_token → pass the token through)
  → upstream MCP endpoint (LiteLLM / or custom base_url, e.g. /api/mcp)
       ↓
  → Memos / N8N / Kryton / … (configured on that MCP server)
```

## Roles

| Role | Who | Area of responsibility |
| --- | --- | --- |
| OAuth AS | Pocket ID | authorize, token, userinfo, JWKS |
| OAuth RS + proxy | **litellm-oauth-facade** | metadata, JWT, ACL, headers → upstream |
| MCP gateway | **LiteLLM** (default) or any Streamable HTTP MCP server | toolsets, MCP servers, tools, keys |
| MCP client | ChatGPT | OAuth + Streamable HTTP |

## Deployment topology

The repository ships a production-ready `docker compose` stack:

| Service | Image | Purpose |
| --- | --- | --- |
| `traefik` | `traefik:v3.1` | Edge, TLS (Let's Encrypt), routing by host via Docker labels |
| `facade` | `ghcr.io/cbrogg/oauth_proxy:latest` | OAuth RS + proxy |
| `pocketid` | `ghcr.io/stonith404/pocket-id:latest` | OAuth Authorization Server |
| `litellm` | `ghcr.io/berriai/litellm-database:main-latest` | MCP gateway / toolsets |
| `postgres` | `postgres:17-alpine` | LiteLLM database |

All public services are exposed through Traefik on distinct hostnames. The facade talks to LiteLLM over the **internal** compose network (`http://litellm:4000`), while the OAuth endpoints point at the **public** Pocket ID hostname — this keeps the JWT `iss`/`aud` consistent.

## Requirements

- Go 1.26+ (local mode) **or** Docker / Docker Compose (stack).
- Public DNS `A`/`CNAME` records for the three domains → the host (required for Let's Encrypt).
- Ports `80` and `443` reachable from the internet.

## Quick Start (Docker Compose, production)

### 1. Prerequisites

- A Docker host (CE) with `docker compose` v2 and `git`.
- Three public domain names you control:
  - facade, e.g. `mcp-auth.example.com`
  - Pocket ID, e.g. `id.example.com`
  - LiteLLM, e.g. `litellm.example.com`
- DNS `A` (or `CNAME`) records for all three pointing at the host, and external access to ports `80`/`443`.

Clone the repository and create your environment:

```sh
git clone <your-repo-url> && cd oauth_proxy
cp .env.example .env
# create the ACME certificate store (must exist and be writable before Traefik starts)
touch deploy/acme.json && chmod 600 deploy/acme.json
```

### 2. Configure `.env`

Open `.env` and fill every value:

- **Domains**: `DOMAIN_FACADE`, `DOMAIN_POCKETID`, `DOMAIN_LITELLM` — the three public hostnames.
- **TLS**: `ACME_EMAIL` — the Let's Encrypt contact address.
- **PostgreSQL**: `POSTGRES_USER`, `POSTGRES_PASSWORD` (strong), `POSTGRES_DB`.
- **LiteLLM**: `LITELLM_MASTER_KEY` (used to log in to the LiteLLM admin UI / API) and `LITELLM_SALT_KEY` (used to hash keys; **must stay stable** — the DB is unreadable after it changes).
- **Facade user**: `POCKET_ID_USER_SUB` — from step 5; `LITELLM_KEY_USER1_MEMOS` / `LITELLM_KEY_USER1_N8N` — from step 6.

### 3. First boot

Start services that are needed for setup (mock values for the not-yet-known entries are fine — they are read by the facade, which will restart later):

```sh
docker compose up -d
docker compose ps
```

Traefik pulls certs for the domains (may take up to ~1–2 min). Watch logs if needed:

```sh
docker compose logs -f traefik
```

### 4. Configure LiteLLM (create toolsets + keys)

Open `https://<DOMAIN_LITELLM>` and log in with `LITELLM_MASTER_KEY`:

- Create an MCP **toolset** for each backend (e.g. `memos`, `n8n`).
- Create a **Virtual Key** per user per toolset (e.g. `user1-memos`, `user1-n8n`).

Write the generated keys into `.env`:
`LITELLM_KEY_USER1_MEMOS`, `LITELLM_KEY_USER1_N8N`.

### 5. Configure Pocket ID (AS + OIDC client)

Open `https://<DOMAIN_POCKETID>`. On the **first** visit Pocket ID asks you to create the admin account — do it and finish onboarding.

Then:

- Open the **user** the ChatGPT person uses and copy its **User ID** (this is `sub`) → `POCKET_ID_USER_SUB`.
- Create or select an OAuth client for the ChatGPT MCP connection. Add the **exact Redirect URI shown in ChatGPT's connection UI** to Pocket ID's allowlist; the facade URL is not the callback URI. If you choose a pre-registered client mode, enter its Client ID in ChatGPT's connection settings.
- Make sure the authorization server preserves the `resource` parameter sent by ChatGPT in OAuth requests in the access token's `aud` claim. For each toolset, the expected value is its full MCP endpoint URI, for example `https://<DOMAIN_FACADE>/toolset/memos/mcp`.

### 6. Restart the facade with the real values

```sh
docker compose up -d facade
```

If the facade fails to start (it needs Pocket ID reachable at boot), compose will retry automatically (`restart: unless-stopped`).

### 7. Verify

Endpoints and flows to check:

```sh
# readiness
curl -s https://<DOMAIN_FACADE>/healthz
curl -s https://<DOMAIN_FACADE>/readyz
# OAuth protected-resource metadata (ChatGPT discovers MCP from this)
curl -fsS https://<DOMAIN_FACADE>/.well-known/oauth-protected-resource/toolset/memos/mcp
```

Smoke tests (set `FACADE_URL`/`LITELLM_URL`, export a real Pocket ID `ACCESS_TOKEN`):

```sh
FACADE_URL=https://<DOMAIN_FACADE> \
LITELLM_URL=https://<DOMAIN_LITELLM> \
ACCESS_TOKEN=<pocket-id-access-token> \
  bash scripts/smoke.sh
```

### 8. Connect ChatGPT

In ChatGPT Apps, set the OAuth flow to the facade:

- Choose an OAuth client mode supported by ChatGPT. For a pre-registered OAuth client, enter its Client ID; copy the redirect URI from ChatGPT's connection UI and register it in Pocket ID.
- **MCP server URL** = `https://<DOMAIN_FACADE>/toolset/<NAME>/mcp` for each toolset.

The user logs in on Pocket ID; ChatGPT obtains an access token and calls the facade, which validates it and proxies to LiteLLM.

## Local / single-container mode (development)

You do not need LiteLLM/Pocket ID in the repo to build just the facade:

```sh
go build -o facade ./cmd/facade
./facade -config config.yaml
```

Or via Docker on the facade alone:

```sh
docker run --rm -p 8080:8080 \
  -v "$PWD/config.yaml:/config/config.yaml:ro" \
  -e LITELLM_KEY_USER1_MEMOS=... \
  -e LITELLM_KEY_USER1_N8N=... \
  ghcr.io/cbrogg/oauth_proxy:latest
```

The build runs from `cmd/facade`, the binary is named `facade`, and it listens on port `8080`. The default config path is `/config/config.yaml` (flag `-config`).

## Configuration

See [`config.example.yaml`](config.example.yaml). The config is loaded from YAML, and values of the form `${ENV_VAR}` are substituted from the environment. In the compose stack this file is `deploy/facade-config.yaml`, mounted at `/config/config.yaml` inside the container.

```yaml
server:
  listen: ":8080"
  public_url: "https://YOUR-PUBLIC-FACADE-DOMAIN"   # required
  log_level: "info"
  cors:
    allowed_origins: ["https://app.example.com"]    # empty = allow any origin
    allowed_methods: ["GET", "POST", "DELETE", "OPTIONS"]
    allowed_headers: ["Authorization", "Content-Type"]
    allow_credentials: false
    max_age: "1h"

litellm:
  base_url: "https://YOUR-LITELLM-DOMAIN"
  timeout: "60s"
  shared_key_allowed: false      # true only for a dev prototype

pocket_id:
  issuer: "https://YOUR-POCKET-ID-ISSUER"
  discovery_url: "https://YOUR-POCKET-ID-ISSUER/.well-known/openid-configuration"
  discovery_cache_ttl: "5m"
  jwks_uri: "https://YOUR-POCKET-ID-ISSUER/.well-known/jwks.json"
  jwks_cache_ttl: "1h"
  userinfo_endpoint: "https://YOUR-POCKET-ID-ISSUER/api/oidc/userinfo"
  userinfo_cache_ttl: "5m"
  token_validation:
    require_token_type: "oauth-access-token"
    clock_skew: "1m"

identity:
  match_by: "sub"

# Key = email (label). Lookup is done by the field sub (= Pocket ID user id).
toolsets:
  # LiteLLM toolset: appstream = litellm.base_url, facade path preserved.
  memos: {}
  n8n: {}
  # Generic Streamable HTTP MCP endpoint (not LiteLLM). The facade path
  # /toolset/kryton/mcp maps onto https://kryton.example.com/api/mcp.
  # forward_access_token: pass the validated token upstream instead of headers.
  kryton:
    base_url: "https://kryton.example.com/api/mcp"
    timeout: "60s"
    forward_access_token: false

users:
  user@example.com:
    sub: "${POCKET_ID_USER_SUB}"
    toolsets:
      memos:
        headers:
          x-litellm-api-key: "Bearer ${LITELLM_KEY_USER1_MEMOS}"
      n8n:
        headers:
          x-litellm-api-key: "Bearer ${LITELLM_KEY_USER1_N8N}"
      kryton:
        headers:
          x-api-key: "${KRYTON_API_KEY_USER1}"
```

> In the compose deployment, `litellm.base_url` is the **internal** `http://litellm:4000`; `pocket_id.*` point to the **public** Pocket ID hostname. The example above shows the general (local) form.

### Required fields

- `server.public_url` — the public address of the facade (used in metadata and `WWW-Authenticate`).
- `litellm.base_url` — the **default** upstream (scheme + host). Per-toolset `base_url` overrides it.
- `pocket_id.issuer`.
- `toolsets` and `users` must not be empty.

`litellm.base_url` must be scheme + host only (no path). A per-toolset `toolsets.<name>.base_url` may carry a path prefix that maps to the upstream MCP endpoint. There is **no** mandatory header anymore: a grant may be stateless (e.g. its toolset uses `forward_access_token`) or point at a public endpoint.

### User field breakdown

- The map key is the user's email (label).
- `sub` — the user identifier in Pocket ID; the lookup is done by it.
- `toolsets.<name>.headers` — the headers injected into the outgoing request to the upstream (usually a per-user `x-litellm-api-key` for LiteLLM, or any header for a generic endpoint).

### Toolset upstream field breakdown

- `toolsets.<name>.base_url` — optional. When set, the toolset proxies to this URL (path prefix allowed) instead of `litellm.base_url`, and `/toolset/<name>/mcp` is mapped onto it. This is how you connect a **non-LiteLLM** Streamable HTTP MCP server, e.g. `https://kryton.example.com/api/mcp`.
- `toolsets.<name>.timeout` — optional per-toolset upstream timeout (defaults to `litellm.timeout`).
- `toolsets.<name>.forward_access_token` — when `true`, the caller's validated Pocket ID access token is passed upstream in `Authorization` instead of stripping it and injecting static headers. Choose **one** auth strategy per toolset.

### CORS

Browser-facing MCP clients (ChatGPT Apps, web UIs) need CORS. The facade handles both the preflight (`OPTIONS`, replies `204`) and actual requests, and adds `Vary: Origin` so intermediaries cache per origin.

- `server.cors.allowed_origins` — exact origins permitted. An **empty list allows any origin** (each response reflects the request `Origin`). No wildcard syntax.
- `server.cors.allowed_methods` / `allowed_headers` — what browsers may use/send (defaults reflect the facade's routes and `Authorization`/`Content-Type`).
- `server.cors.allow_credentials` — sends `Access-Control-Allow-Credentials`. Keep `false` unless the facade is behind a shared domain with cookies; it implicitly disables the `*` allow-all form.
- `server.cors.max_age` — how long a browser may cache a preflight (e.g. `1h`).

## URL routes

For each toolset `NAME` the following are exposed:

- `/toolset/NAME/mcp` and `/toolset/NAME/mcp/` — the MCP server method (POST/GET/DELETE) with OAuth checks.
- `/.well-known/oauth-protected-resource/toolset/NAME/mcp` — protected-resource metadata.
- `/.well-known/openid-configuration/toolset/NAME/mcp` — mirror of the Pocket ID discovery.
- `/.well-known/oauth-authorization-server/toolset/NAME/mcp` — mirror of the discovery (alias).
- The same `.well-known` endpoints are also mirrored at the base path of the toolset.

Operational:

- `/healthz` — liveness.
- `/readyz` — readiness (ready once valid JWKS are loaded).
- `/metrics` — Prometheus metrics.

## Authorization flow

For a protected request the following chain of checks runs:

1. `RequireBearer` — `Authorization: Bearer …` is present.
2. `JWTValidate` — crypto-validates the RS256 signature against JWKS, iss, token type, and expiry (with leeway).
3. `ResourceAudience` — the token's `aud` must contain the current toolset's MCP resource URI (the `resource` value from the OAuth request).
4. `UserinfoResolve` — a non-white user → `403`; otherwise a `userinfo` request to the AS (cached) and a cross-check of `sub`/`email`.
5. `UserWhitelist` — a grant for the specific toolset exists; headers are injected (or the token is forwarded when `forward_access_token` is set).

The outgoing request to the upstream is stripped of `Authorization`, `Cookie`, `X-Forwarded-Access-Token`, and the client's `x-litellm-api-key`, then the user headers are injected. With `toolsets.<name>.forward_access_token: true` the validated `Authorization` is kept and forwarded instead.

## Metrics (Prometheus)

Exposed on `/metrics` with the `facade_` prefix:

- `facade_http_requests_total{route,method,status}`
- `facade_auth_failures_total{reason}`
- `facade_proxy_duration_seconds{toolset}`
- `facade_userinfo_cache_hits_total` / `facade_userinfo_cache_misses_total`

## Tests

```sh
go test ./...
```

## Name and structure

- Module: `litellm-oauth-facade`.
- Entry point: `cmd/facade`.
- Packages: `config`, `httpserver`, `middleware`, `proxy`, `metadata`, `identity`, `pocketid`, `metrics`, `logging`, `authctx`.
