import assert from "node:assert/strict";
import express from "express";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config.js";

function makeSecurityConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  return {
    port: 0,
    baseUrl: "http://127.0.0.1:0",
    databasePath: ":memory:",
    encryptionKey: "test-dino-sec-key",
    oauthClientId: "dino_client_sec",
    oauthClientSecret: "dino_secret_sec",
    oauthAllowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
    dashboardPassword: "super_strong_dash_password",
    dashboardSessionTtlMs: 3600_000,
    serviceTimeoutMs: 3000,
    manifestCacheTtlMs: 30000,
    ...overrides,
  };
}

describe("Dino MCP Security Hardening", () => {
  it("sets security headers, hides X-Powered-By, and keeps /health minimal", async () => {
    const { app, db } = createApp(makeSecurityConfig());
    db.createService({
      id: "secret-svc",
      name: "Secret",
      baseUrl: "http://secret-svc:3000",
    });
    const server = app.listen(0);
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const res = await fetch(`${base}/health`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("x-powered-by"), null);
      assert.equal(res.headers.get("x-content-type-options"), "nosniff");
      assert.equal(res.headers.get("x-frame-options"), "SAMEORIGIN");
      assert.equal(res.headers.get("referrer-policy"), "no-referrer");
      const body = (await res.json()) as Record<string, unknown>;
      assert.equal(body.status, "ok");
      assert.equal(body.services, undefined);
    } finally {
      server.close();
      db.close();
    }
  });

  it("issues revocable dashboard sessions with Max-Age and invalidates on logout/revoke-all", async () => {
    const cfg = makeSecurityConfig();
    const { app, db } = createApp(cfg);
    const server = app.listen(0);
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const loginRes = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: cfg.dashboardPassword }),
      });
      assert.equal(loginRes.status, 200);
      const setCookie = loginRes.headers.get("set-cookie") || "";
      assert.ok(setCookie.includes("HttpOnly"));
      assert.ok(setCookie.includes("Max-Age=3600"));
      const cookieHeader = setCookie.split(";")[0];

      const okRes = await fetch(`${base}/api/status`, { headers: { Cookie: cookieHeader } });
      assert.equal(okRes.status, 200);

      // Logout revokes the session server-side
      const logoutRes = await fetch(`${base}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: cookieHeader },
      });
      assert.equal(logoutRes.status, 200);

      const afterLogout = await fetch(`${base}/api/status`, { headers: { Cookie: cookieHeader } });
      assert.equal(afterLogout.status, 401);

      // Login again, then revoke-all
      const login2 = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: cfg.dashboardPassword }),
      });
      const cookie2 = (login2.headers.get("set-cookie") || "").split(";")[0];
      const revokeAll = await fetch(`${base}/api/sessions/revoke-all`, {
        method: "POST",
        headers: { Cookie: cookie2 },
      });
      assert.equal(revokeAll.status, 200);

      const afterRevokeAll = await fetch(`${base}/api/status`, { headers: { Cookie: cookie2 } });
      assert.equal(afterRevokeAll.status, 401);
    } finally {
      server.close();
      db.close();
    }
  });

  it("rate limits repeated /api/auth/login attempts with 429", async () => {
    const cfg = makeSecurityConfig();
    const { app, db } = createApp(cfg);
    const server = app.listen(0);
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      for (let i = 0; i < 10; i++) {
        const r = await fetch(`${base}/api/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: "wrong" }),
        });
        assert.equal(r.status, 401);
      }
      const blocked = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: cfg.dashboardPassword }),
      });
      assert.equal(blocked.status, 429);
      assert.ok(blocked.headers.get("retry-after"));
    } finally {
      server.close();
      db.close();
    }
  });

  it("enforces OAuth redirect_uri allowlist, SSRF guard, and proxy header sanitization", async () => {
    const upstream = express();
    upstream.get("/check", (req, res) => {
      res.setHeader("Set-Cookie", "evil=1; Path=/");
      res.json({
        hasAuth: Boolean(req.headers.authorization),
        hasInternal: Boolean(req.headers["x-internal-token"]),
      });
    });
    const upServer = upstream.listen(0);
    const upPort = (upServer.address() as AddressInfo).port;

    const cfg = makeSecurityConfig();
    const { app, db } = createApp(cfg);
    const server = app.listen(0);
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      // OAuth allowlist rejects unlisted https URL
      const badAuthz = await fetch(
        `${base}/oauth/authorize?client_id=${cfg.oauthClientId}&redirect_uri=${encodeURIComponent("https://evil.example/cb")}`
      );
      assert.equal(badAuthz.status, 400);

      const goodAuthz = await fetch(
        `${base}/oauth/authorize?client_id=${cfg.oauthClientId}&redirect_uri=${encodeURIComponent("https://claude.ai/api/mcp/auth_callback")}`
      );
      assert.equal(goodAuthz.status, 200);

      // Login
      const loginRes = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: cfg.dashboardPassword }),
      });
      const cookie = (loginRes.headers.get("set-cookie") || "").split(";")[0];

      // SSRF blocked
      const ssrfRes = await fetch(`${base}/api/services`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          id: "meta",
          name: "Meta",
          baseUrl: "http://169.254.169.254/latest/meta-data",
        }),
      });
      assert.equal(ssrfRes.status, 400);

      // Register valid service and check proxy header stripping
      const regRes = await fetch(`${base}/api/services`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          id: "up",
          name: "Up",
          baseUrl: `http://127.0.0.1:${upPort}`,
          hasDashboard: true,
        }),
      });
      assert.equal(regRes.status, 201);

      const proxyRes = await fetch(`${base}/apps/up/check`, {
        headers: {
          Cookie: cookie,
          Authorization: "Bearer secret",
          "X-Internal-Token": "internal-secret",
        },
      });
      assert.equal(proxyRes.status, 200);
      assert.equal(proxyRes.headers.get("set-cookie"), null);
      const data = (await proxyRes.json()) as { hasAuth: boolean; hasInternal: boolean };
      assert.equal(data.hasAuth, false);
      assert.equal(data.hasInternal, false);
    } finally {
      server.close();
      upServer.close();
      db.close();
    }
  });
});
