import assert from "node:assert/strict";
import express from "express";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config.js";

function makeTestConfig(): AppConfig {
  return {
    port: 0,
    baseUrl: "http://127.0.0.1:0",
    databasePath: ":memory:",
    encryptionKey: "test-dino-encryption-key",
    oauthClientId: "dino_client_test",
    oauthClientSecret: "dino_secret_test_123",
    oauthAllowedRedirectUris: [],
    dashboardPassword: "dino_dash_password",
    dashboardSessionTtlMs: 3600_000,
    serviceTimeoutMs: 3000,
    manifestCacheTtlMs: 30000,
  };
}

function createMockMicroservice(requiredToken: string) {
  const app = express();
  app.use(express.json());

  app.get("/health", (_req, res) => {
    res.json({ status: "ok", version: "1.0.0" });
  });

  app.get("/", (_req, res) => {
    res.type("html").send("<h1>Mock Microservice Dashboard</h1>");
  });

  app.use("/internal", (req, res, next) => {
    if (req.headers["x-internal-token"] !== requiredToken) {
      res.status(401).json({ error: "Invalid X-Internal-Token" });
      return;
    }
    next();
  });

  app.get("/internal/manifest", (_req, res) => {
    res.json({
      id: "mocksvc",
      name: "Mock Microservice",
      description: "Microserviço de teste Dino Contract v1",
      version: "1.0.0",
      readOnly: true,
      hasDashboard: true,
      tools: [
        {
          name: "ping",
          description: "Responde pong com o texto enviado",
          inputSchema: {
            type: "object",
            properties: {
              message: { type: "string" },
            },
            required: ["message"],
          },
        },
      ],
    });
  });

  app.post("/internal/tools/:toolName", (req, res) => {
    const { toolName } = req.params;
    const args = ((req.body as { args?: Record<string, unknown> })?.args ?? {}) as Record<string, unknown>;
    if (toolName === "ping") {
      res.json({
        content: [{ type: "text", text: `pong:${String(args.message || "")}` }],
        isError: false,
      });
      return;
    }
    res.status(404).json({ content: [{ type: "text", text: "Unknown tool" }], isError: true });
  });

  return app;
}

describe("Dino Super MCP Gateway End-to-End", () => {
  it("aggregates REST microservices on /mcp and /mcp/:serviceId, enforces OAuth + Dashboard Auth, and proxies /apps/:serviceId/", async () => {
    const internalToken = "internal_secret_mock_999";
    const mockApp = createMockMicroservice(internalToken);
    const mockServer = mockApp.listen(0);
    const mockPort = (mockServer.address() as AddressInfo).port;
    const mockBaseUrl = `http://127.0.0.1:${mockPort}`;

    const cfg = makeTestConfig();
    const { app, db } = createApp(cfg);
    const gwServer = app.listen(0);
    const gwPort = (gwServer.address() as AddressInfo).port;
    const gwBase = `http://127.0.0.1:${gwPort}`;

    try {
      // 1. Restricted OAuth disables open registration
      const regRes = await fetch(`${gwBase}/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: "Evil", redirect_uris: ["https://evil.example/cb"] }),
      });
      assert.equal(regRes.status, 403);

      // 2. Dashboard /api/status requires authentication
      const unauthStatus = await fetch(`${gwBase}/api/status`);
      assert.equal(unauthStatus.status, 401);

      // 3. Login sets HttpOnly session cookie
      const loginRes = await fetch(`${gwBase}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: cfg.dashboardPassword }),
      });
      assert.equal(loginRes.status, 200);
      const setCookie = loginRes.headers.get("set-cookie") || "";
      assert.ok(setCookie.includes("dino_dash_session="));
      const cookieHeader = setCookie.split(";")[0];

      // 4. Register microservice with encrypted internalToken (never leaked back)
      const createRes = await fetch(`${gwBase}/api/services`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({
          id: "mocksvc",
          name: "Mock Microservice",
          baseUrl: mockBaseUrl,
          internalToken,
          hasDashboard: true,
        }),
      });
      assert.equal(createRes.status, 201);
      const createText = await createRes.text();
      assert.ok(!createText.includes(internalToken), "internalToken must never be leaked");

      // 5. Obtain OAuth Bearer token via client_credentials
      const basic = Buffer.from(`${cfg.oauthClientId}:${cfg.oauthClientSecret}`).toString("base64");
      const tokenRes = await fetch(`${gwBase}/oauth/token`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Authorization: `Basic ${basic}`,
        },
        body: new URLSearchParams({ grant_type: "client_credentials" }),
      });
      assert.equal(tokenRes.status, 200);
      const { access_token: accessToken } = (await tokenRes.json()) as { access_token: string };

      // 6. Unified /mcp lists prefixed tool `mocksvc__ping` and calls it over REST
      const listUnifiedRes = await fetch(`${gwBase}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      });
      assert.equal(listUnifiedRes.status, 200);
      assert.ok((await listUnifiedRes.text()).includes("mocksvc__ping"));

      const callUnifiedRes = await fetch(`${gwBase}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "mocksvc__ping", arguments: { message: "hello-dino" } },
        }),
      });
      assert.equal(callUnifiedRes.status, 200);
      assert.ok((await callUnifiedRes.text()).includes("pong:hello-dino"));

      // 7. Scoped /mcp/mocksvc lists short tool `ping` and executes it
      const callScopedRes = await fetch(`${gwBase}/mcp/mocksvc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "ping", arguments: { message: "scoped" } },
        }),
      });
      assert.equal(callScopedRes.status, 200);
      assert.ok((await callScopedRes.text()).includes("pong:scoped"));

      // 8. Global audit log captured both calls
      const logs = db.listAuditLogs(10);
      assert.equal(logs.length, 2);
      assert.equal(logs[0].serviceId, "mocksvc");
      assert.equal(logs[0].toolName, "ping");

      // 9. Authenticated reverse proxy /apps/mocksvc/ blocks unauthenticated and serves with cookie
      const unauthProxy = await fetch(`${gwBase}/apps/mocksvc/`, { redirect: "manual" });
      assert.equal(unauthProxy.status, 401);

      const authProxy = await fetch(`${gwBase}/apps/mocksvc/`, {
        headers: { Cookie: cookieHeader },
      });
      assert.equal(authProxy.status, 200);
      assert.ok((await authProxy.text()).includes("Mock Microservice Dashboard"));

      // 10. Pausing service returns 403 on /mcp/mocksvc
      const pauseRes = await fetch(`${gwBase}/api/services/mocksvc`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader },
        body: JSON.stringify({ enabled: false }),
      });
      assert.equal(pauseRes.status, 200);

      const disabledCall = await fetch(`${gwBase}/mcp/mocksvc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list", params: {} }),
      });
      assert.equal(disabledCall.status, 403);
    } finally {
      gwServer.close();
      mockServer.close();
      db.close();
    }
  });
});
