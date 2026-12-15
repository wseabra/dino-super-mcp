# Dino Super MCP (`dino-mcp`)

A self-hosted **Super MCP Gateway** that provides a single HTTPS entry point (e.g., behind a reverse proxy or Tailscale Serve/Funnel) for aggregating internal REST microservices over a private Docker bridge network (`dino-net`) using **Dino Service Contract v1**.

## Features

- **Aggregated Super MCP (`POST /mcp`)**: Exposes tools from all active microservices under `<serviceId>__<tool>` prefixes.
- **Isolated Per-Service MCP (`POST /mcp/:serviceId`)**: Exposes tools for a single microservice with their original short names (e.g., `/mcp/crossmail`).
- **OAuth 2.1 + PKCE S256 & API Tokens**: Supports restricted OAuth 2.1 (`OAUTH_CLIENT_ID` + `OAUTH_CLIENT_SECRET`, disabling open `/oauth/register`), optional `OAUTH_ALLOWED_REDIRECT_URIS`, and revocable Bearer API tokens.
- **Central Admin Dashboard (`/`, `/api/*`)**: Manage registered microservices, API tokens, OAuth clients, global Kill Switch, and audit logs. Protected by `DASHBOARD_PASSWORD` with `HttpOnly` SHA-256-hashed revocable session tokens.
- **Authenticated Sub-Dashboard Reverse Proxy (`/apps/:serviceId/*`)**: Safely proxies each microservice's internal web UI while stripping `Authorization`, `X-Internal-Token`, and `X-Dashboard-Password` upstream and `Set-Cookie` downstream.
- **Security Hardening**: AES-256-GCM encryption at rest for `X-Internal-Token` secrets, endpoint rate limiting, SSRF validation blocking link-local/metadata addresses, strict security headers, and `BASE_URL`-scoped CORS.

## Endpoints

| Endpoint | Description |
| :--- | :--- |
| `GET /health` | Minimal healthcheck (`{"status":"ok","mode":"dino_super_mcp"}`) |
| `POST/GET/DELETE /mcp` | Aggregated Super MCP endpoint (`<serviceId>__<tool>`) |
| `POST/GET/DELETE /mcp/:serviceId` | Isolated MCP endpoint for a single microservice |
| `/.well-known/*`, `/oauth/*` | OAuth 2.1 metadata discovery, authorization, and token endpoints |
| `/`, `/api/*` | Central admin dashboard and REST API |
| `/apps/:serviceId/*` | Authenticated reverse proxy to microservice dashboards |

## Microservice Contract (`Dino Service Contract v1`)

Any service (Node.js, Python, Go, etc.) on the `dino-net` Docker network can plug into `dino-mcp` by implementing three HTTP endpoints:

1. `GET /health` → `{ "status": "ok", "version": "0.1.0" }`
2. `GET /internal/manifest` (validated with `X-Internal-Token`) →
   ```json
   {
     "id": "myservice",
     "name": "My Service",
     "description": "Short description",
     "version": "0.1.0",
     "readOnly": true,
     "hasDashboard": false,
     "tools": [
       {
         "name": "example_tool",
         "description": "Tool description",
         "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
       }
     ]
   }
   ```
3. `POST /internal/tools/:toolName` (validated with `X-Internal-Token`) → receives `{ "args": {}, "context": { "requestId": "...", "caller": "dino-mcp" } }` and returns `{ "content": [{ "type": "text", "text": "..." }], "isError": false }`.

## Companion Microservices

- [`wseabra/crossmail`](https://github.com/wseabra/crossmail) — 100% read-only multi-account email MCP (IMAP & Gmail OAuth bridge)
- [`wseabra/conta-mcp`](https://github.com/wseabra/conta-mcp) — Read-only Open Finance MCP in Python (Pluggy & mock provider)
- [`wseabra/br-accounting-mcp`](https://github.com/wseabra/br-accounting-mcp) — Brazilian PJ accounting & cash-book microservice (encrypted cookie session & DARF PDF parser)

## Quickstart

### Local Development (Node.js >= 22.5)

```bash
cp .env.example .env
# Fill ENCRYPTION_KEY, DASHBOARD_PASSWORD, OAUTH_CLIENT_ID, and OAUTH_CLIENT_SECRET
npm ci
npm run typecheck
npm run build
npm test
npm start
```

### Docker Compose + Reverse Proxy / Tailscale

```bash
cp .env.example .env
# Set BASE_URL=https://mcp.example.com and strong secrets in .env
docker compose up -d --build
```

The container binds only to `127.0.0.1:3000` and creates the `dino-net` Docker bridge. Expose it via your reverse proxy (Caddy/Nginx) or Tailscale:

```bash
# Private to your Tailnet
sudo tailscale serve --bg 3000

# Or public HTTPS via Tailscale Funnel (ensure OAUTH_CLIENT_ID/SECRET & DASHBOARD_PASSWORD are set)
sudo tailscale funnel --bg 3000
```

## License

[MIT](LICENSE)
