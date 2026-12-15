import crypto from "node:crypto";
import express, { type NextFunction, type Request, type Response, type Router } from "express";
import type { AppConfig } from "../config.js";
import { createRateLimiter } from "../core/rateLimit.js";
import { timingSafeEqualStr } from "../core/crypto.js";
import type { AppDatabase } from "../db/database.js";

const SESSION_COOKIE_NAME = "dino_dash_session";

function isRestrictedOAuth(config: AppConfig): boolean {
  return Boolean(config.oauthClientId && config.oauthClientSecret);
}

function isValidRedirectUri(uri: string, config: AppConfig): boolean {
  try {
    const parsed = new URL(uri);
    const isAllowedScheme =
      parsed.protocol === "https:" ||
      (parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1"));
    if (!isAllowedScheme) return false;

    if (config.oauthAllowedRedirectUris.length > 0) {
      return config.oauthAllowedRedirectUris.some((allowed) => {
        try {
          const a = new URL(allowed);
          return a.origin === parsed.origin && a.pathname === parsed.pathname;
        } catch {
          return false;
        }
      });
    }
    return true;
  } catch {
    return false;
  }
}

function extractClientCredentials(
  req: Request,
  body: Record<string, string>
): { clientId: string; clientSecret: string } {
  const authHeader = req.headers.authorization || "";
  const basicMatch = authHeader.match(/^Basic\s+(.+)$/i);
  if (basicMatch) {
    try {
      const decoded = Buffer.from(basicMatch[1].trim(), "base64").toString("utf8");
      const sepIdx = decoded.indexOf(":");
      if (sepIdx !== -1) {
        return {
          clientId: decoded.slice(0, sepIdx),
          clientSecret: decoded.slice(sepIdx + 1),
        };
      }
    } catch {
      // fall through
    }
  }
  return {
    clientId: String(body.client_id || ""),
    clientSecret: String(body.client_secret || ""),
  };
}

function verifyStaticClientCredentials(config: AppConfig, clientId: string, clientSecret: string): boolean {
  if (!isRestrictedOAuth(config)) return false;
  return (
    timingSafeEqualStr(clientId, config.oauthClientId) &&
    timingSafeEqualStr(clientSecret, config.oauthClientSecret)
  );
}

function verifyPkce(codeVerifier: string, codeChallenge: string, method: string): boolean {
  if (method === "S256") {
    const hash = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
    return hash === codeChallenge;
  }
  return false;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// --- Dashboard Session Cookie (shared by /api/* and /apps/:serviceId/* proxy) ---

function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

export function isDashboardAuthenticated(req: Request, db: AppDatabase, config: AppConfig): boolean {
  if (!config.dashboardPassword) return true;

  const headerPwd = String(req.headers["x-dashboard-password"] || "");
  if (headerPwd && timingSafeEqualStr(headerPwd, config.dashboardPassword)) {
    return true;
  }

  const cookies = parseCookieHeader(req.headers.cookie);
  const sessionVal = cookies[SESSION_COOKIE_NAME] || "";
  if (sessionVal && db.verifyDashboardSession(sessionVal)) {
    return true;
  }

  return false;
}

export function setDashboardSessionCookie(res: Response, db: AppDatabase, config: AppConfig): void {
  if (!config.dashboardPassword) return;
  const token = db.createDashboardSession(config.dashboardSessionTtlMs);
  const maxAgeSec = Math.max(60, Math.floor(config.dashboardSessionTtlMs / 1000));
  const isHttps = config.baseUrl.startsWith("https://");
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSec}`,
    ...(isHttps ? ["Secure"] : []),
  ];
  res.setHeader("Set-Cookie", attrs.join("; "));
}

export function clearDashboardSessionCookie(req: Request, res: Response, db: AppDatabase, config: AppConfig): void {
  const cookies = parseCookieHeader(req.headers.cookie);
  const sessionVal = cookies[SESSION_COOKIE_NAME] || "";
  if (sessionVal) {
    db.revokeDashboardSession(sessionVal);
  }
  const isHttps = config.baseUrl.startsWith("https://");
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=0",
    ...(isHttps ? ["Secure"] : []),
  ];
  res.setHeader("Set-Cookie", attrs.join("; "));
}

export function createDashboardAuthMiddleware(db: AppDatabase, config: AppConfig) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (isDashboardAuthenticated(req, db, config)) {
      next();
      return;
    }
    res.status(401).json({ error: "Dashboard password required" });
  };
}

/**
 * Protects /mcp and /mcp/:serviceId endpoints.
 */
export function createMcpAuthMiddleware(db: AppDatabase, config: AppConfig) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const authHeader = req.headers.authorization || "";

    if (isRestrictedOAuth(config)) {
      const basicMatch = authHeader.match(/^Basic\s+(.+)$/i);
      if (basicMatch) {
        try {
          const decoded = Buffer.from(basicMatch[1].trim(), "base64").toString("utf8");
          const sepIdx = decoded.indexOf(":");
          if (sepIdx !== -1) {
            const clientId = decoded.slice(0, sepIdx);
            const clientSecret = decoded.slice(sepIdx + 1);
            if (verifyStaticClientCredentials(config, clientId, clientSecret)) {
              next();
              return;
            }
          }
        } catch {
          // fall through
        }
        res
          .status(401)
          .setHeader(
            "WWW-Authenticate",
            `Bearer error="invalid_token", resource_metadata="${config.baseUrl}/.well-known/oauth-protected-resource"`
          )
          .json({ error: "invalid_client", error_description: "Invalid client_id or client_secret" });
        return;
      }
    }

    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match) {
      res
        .status(401)
        .setHeader(
          "WWW-Authenticate",
          `Bearer resource_metadata="${config.baseUrl}/.well-known/oauth-protected-resource"`
        )
        .json({ error: "unauthorized", error_description: "Bearer token required" });
      return;
    }

    const token = match[1].trim();
    if (db.verifyOAuthAccessToken(token) || db.verifyApiToken(token)) {
      next();
      return;
    }

    res
      .status(401)
      .setHeader(
        "WWW-Authenticate",
        `Bearer error="invalid_token", resource_metadata="${config.baseUrl}/.well-known/oauth-protected-resource"`
      )
      .json({ error: "invalid_token", error_description: "Token is invalid or expired" });
  };
}

export function createOAuthRouter(db: AppDatabase, config: AppConfig): Router {
  const router = express.Router();
  const oauthAuthorizeLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 20, keyPrefix: "oauth-authz" });
  const oauthTokenLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 60, keyPrefix: "oauth-token" });

  router.get("/.well-known/oauth-protected-resource", (_req, res) => {
    res.json({
      resource: `${config.baseUrl}/mcp`,
      authorization_servers: [config.baseUrl],
      scopes_supported: ["mcp:read", "mail:read"],
      bearer_methods_supported: ["header"],
    });
  });

  router.get("/.well-known/oauth-authorization-server", (_req, res) => {
    const restricted = isRestrictedOAuth(config);
    res.json({
      issuer: config.baseUrl,
      authorization_endpoint: `${config.baseUrl}/oauth/authorize`,
      token_endpoint: `${config.baseUrl}/oauth/token`,
      ...(restricted ? {} : { registration_endpoint: `${config.baseUrl}/oauth/register` }),
      response_types_supported: ["code"],
      grant_types_supported: restricted
        ? ["authorization_code", "refresh_token", "client_credentials"]
        : ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: restricted
        ? ["client_secret_basic", "client_secret_post"]
        : ["none"],
      scopes_supported: ["mcp:read", "mail:read"],
    });
  });

  router.post("/oauth/register", (req, res) => {
    if (isRestrictedOAuth(config)) {
      res.status(403).json({
        error: "registration_disabled",
        error_description:
          "Dynamic Client Registration is disabled. Use the configured OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET.",
      });
      return;
    }

    const body = req.body as { client_name?: string; redirect_uris?: string[] };
    const redirectUris = Array.isArray(body?.redirect_uris) ? body.redirect_uris : [];
    if (redirectUris.length === 0) {
      res.status(400).json({ error: "invalid_client_metadata", error_description: "redirect_uris is required" });
      return;
    }

    const client = db.registerOAuthClient(body.client_name || "AI Assistant", redirectUris);
    res.status(201).json({
      client_id: client.clientId,
      client_name: client.clientName,
      redirect_uris: client.redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    });
  });

  router.get("/oauth/authorize", (req, res) => {
    const restricted = isRestrictedOAuth(config);
    const clientId = String(req.query.client_id || "");
    const redirectUri = String(req.query.redirect_uri || "");
    const state = String(req.query.state || "");
    const codeChallenge = String(req.query.code_challenge || "");
    const codeChallengeMethod = String(req.query.code_challenge_method || (codeChallenge ? "S256" : ""));
    const scope = String(req.query.scope || "mcp:read");

    let clientName = "AI Assistant";
    if (restricted) {
      if (!timingSafeEqualStr(clientId, config.oauthClientId)) {
        res.status(400).send("Invalid client_id.");
        return;
      }
      if (!isValidRedirectUri(redirectUri, config)) {
        res.status(400).send("Invalid redirect_uri (must be HTTPS or localhost).");
        return;
      }
      if (codeChallenge && codeChallengeMethod !== "S256") {
        res.status(400).send("Only PKCE S256 is supported.");
        return;
      }
      clientName = `Cliente Autorizado (${clientId})`;
    } else {
      const client = db.getOAuthClient(clientId);
      if (!client || !client.redirectUris.includes(redirectUri)) {
        res.status(400).send("Invalid client_id or redirect_uri.");
        return;
      }
      if (!codeChallenge || codeChallengeMethod !== "S256") {
        res.status(400).send("PKCE with S256 is required.");
        return;
      }
      clientName = client.clientName;
    }

    const services = db.listServices().filter((s) => s.enabled);
    const serviceListHtml =
      services.length > 0
        ? services
            .map((s) => `<li><strong>${escapeHtml(s.name)}</strong> (<code>${escapeHtml(s.id)}</code>)</li>`)
            .join("")
        : "<li>Nenhum microserviço ativo ainda (cadastre no dashboard).</li>";

    const passwordFieldHtml = config.dashboardPassword
      ? `<label style="display:block;font-size:12px;color:#94a3b8;margin-top:14px;margin-bottom:4px;font-weight:600;">Senha do Dashboard (obrigatória para aprovar)</label>
         <input type="password" name="dashboard_password" required placeholder="••••••••" style="width:100%;box-sizing:border-box;background:#0f172a;border:1px solid #334155;border-radius:8px;color:#f8fafc;padding:10px 12px;font-size:14px;" />`
      : "";

    res.setHeader("Content-Type", "text/html; charset=utf-8").send(`<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Autorizar ${escapeHtml(clientName)} — Dino Super MCP</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; max-width: 440px; width: 100%; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }
    h1 { font-size: 20px; margin: 0 0 8px; }
    p { color: #94a3b8; font-size: 14px; line-height: 1.5; }
    .badge { display: inline-block; background: #064e3b; color: #6ee7b7; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-bottom: 14px; }
    ul { background: #0f172a; border-radius: 8px; padding: 12px 16px 12px 28px; font-size: 13px; color: #cbd5e1; }
    .actions { display: flex; gap: 10px; margin-top: 20px; }
    button { flex: 1; padding: 11px 16px; border-radius: 8px; border: none; font-weight: 600; cursor: pointer; font-size: 14px; }
    .approve { background: #3b82f6; color: white; }
    .deny { background: #334155; color: #e2e8f0; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">DINO SUPER MCP</span>
    <h1>Autorizar ${escapeHtml(clientName)}</h1>
    <p>Este assistente de IA solicita acesso às ferramentas MCP dos seguintes microserviços ativos no servidor <strong>dino</strong>:</p>
    <ul>${serviceListHtml}</ul>
    <form method="POST" action="${escapeHtml(config.baseUrl)}/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(codeChallengeMethod)}" />
      <input type="hidden" name="scope" value="${escapeHtml(scope)}" />
      ${passwordFieldHtml}
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">Cancelar</button>
        <button class="approve" type="submit" name="decision" value="approve">Autorizar Acesso</button>
      </div>
    </form>
  </div>
</body>
</html>`);
  });

  router.post("/oauth/authorize", oauthAuthorizeLimiter, express.urlencoded({ extended: false }), (req, res) => {
    const restricted = isRestrictedOAuth(config);
    const {
      client_id: clientId,
      redirect_uri: redirectUri,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: codeChallengeMethod,
      scope,
      decision,
      dashboard_password: dashboardPassword,
    } = req.body as Record<string, string>;

    if (restricted) {
      if (!timingSafeEqualStr(clientId || "", config.oauthClientId) || !isValidRedirectUri(redirectUri || "", config)) {
        res.status(400).send("Invalid client or redirect_uri.");
        return;
      }
    } else {
      const client = db.getOAuthClient(clientId || "");
      if (!client || !client.redirectUris.includes(redirectUri || "")) {
        res.status(400).send("Invalid client or redirect_uri.");
        return;
      }
    }

    const target = new URL(redirectUri);
    if (decision !== "approve") {
      target.searchParams.set("error", "access_denied");
      if (state) target.searchParams.set("state", state);
      res.redirect(target.toString());
      return;
    }

    if (config.dashboardPassword && !timingSafeEqualStr(dashboardPassword || "", config.dashboardPassword)) {
      res.status(401).send("Senha do Dashboard incorreta. Volte e tente novamente.");
      return;
    }

    const code = crypto.randomBytes(24).toString("hex");
    db.saveOAuthCode({
      code,
      clientId,
      redirectUri,
      codeChallenge: codeChallenge || "",
      codeChallengeMethod: codeChallenge ? codeChallengeMethod || "S256" : "",
      scope: scope || "mcp:read",
      expiresAt: Date.now() + 5 * 60 * 1000,
    });

    target.searchParams.set("code", code);
    if (state) target.searchParams.set("state", state);
    res.redirect(target.toString());
  });

  router.post("/oauth/token", oauthTokenLimiter, express.urlencoded({ extended: false }), (req, res) => {
    const restricted = isRestrictedOAuth(config);
    const body = (req.body || {}) as Record<string, string>;
    const grantType = body.grant_type;
    const { clientId, clientSecret } = extractClientCredentials(req, body);

    if (restricted && !verifyStaticClientCredentials(config, clientId, clientSecret)) {
      res.status(401).json({
        error: "invalid_client",
        error_description: "Invalid client_id or client_secret",
      });
      return;
    }

    if (grantType === "client_credentials") {
      if (!restricted) {
        res.status(400).json({
          error: "unsupported_grant_type",
          error_description: "Configure OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET to use client_credentials",
        });
        return;
      }
      const scope = body.scope || "mcp:read";
      const tokens = db.issueOAuthToken(clientId, scope);
      res.json({
        access_token: tokens.accessToken,
        token_type: "Bearer",
        expires_in: tokens.expiresIn,
        scope,
      });
      return;
    }

    if (grantType === "authorization_code") {
      const { code, redirect_uri: redirectUri, code_verifier: codeVerifier } = body;
      const saved = db.consumeOAuthCode(code || "");
      if (!saved || saved.clientId !== clientId || saved.redirectUri !== redirectUri) {
        res.status(400).json({ error: "invalid_grant", error_description: "Invalid or expired authorization code" });
        return;
      }
      if (saved.codeChallenge) {
        if (!codeVerifier || !verifyPkce(codeVerifier, saved.codeChallenge, saved.codeChallengeMethod)) {
          res.status(400).json({ error: "invalid_grant", error_description: "PKCE verification failed" });
          return;
        }
      } else if (!restricted) {
        res.status(400).json({ error: "invalid_grant", error_description: "PKCE is required" });
        return;
      }

      const tokens = db.issueOAuthToken(clientId, saved.scope);
      res.json({
        access_token: tokens.accessToken,
        token_type: "Bearer",
        expires_in: tokens.expiresIn,
        refresh_token: tokens.refreshToken,
        scope: saved.scope,
      });
      return;
    }

    if (grantType === "refresh_token") {
      const { refresh_token: refreshToken } = body;
      const rotated = db.rotateOAuthRefreshToken(refreshToken || "", clientId || "");
      if (!rotated) {
        res.status(400).json({ error: "invalid_grant", error_description: "Invalid refresh token" });
        return;
      }
      res.json({
        access_token: rotated.accessToken,
        token_type: "Bearer",
        expires_in: rotated.expiresIn,
        refresh_token: rotated.refreshToken,
        scope: rotated.scope,
      });
      return;
    }

    res.status(400).json({ error: "unsupported_grant_type" });
  });

  return router;
}
