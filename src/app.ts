import cors from "cors";
import express, { type Express } from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createMcpAuthMiddleware, createOAuthRouter } from "./auth/oauth.js";
import type { AppConfig } from "./config.js";
import { ServiceGateway } from "./core/gateway.js";
import { AppDatabase } from "./db/database.js";
import { createMcpHttpHandler } from "./mcp/server.js";
import { createApiRouter } from "./routes/api.js";
import { createServiceProxyRouter } from "./routes/proxy.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface AppContext {
  app: Express;
  db: AppDatabase;
  gateway: ServiceGateway;
}

export function createApp(config: AppConfig): AppContext {
  const db = new AppDatabase(config.databasePath, config.encryptionKey);
  const gateway = new ServiceGateway(db, config);

  const app = express();
  app.set("trust proxy", 1);
  app.disable("x-powered-by");

  const allowedOrigin = (() => {
    try {
      return new URL(config.baseUrl).origin;
    } catch {
      return "";
    }
  })();

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin || origin === allowedOrigin) {
          callback(null, true);
          return;
        }
        callback(null, false);
      },
    })
  );

  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    next();
  });

  app.use(express.json({ limit: "2mb" }));

  // Minimal public healthcheck (avoid leaking internal service inventory)
  app.get("/health", (_req, res) => {
    res.json({
      status: "ok",
      mode: "dino_super_mcp",
    });
  });

  // OAuth 2.1 Discovery, Authorize & Token endpoints
  app.use(createOAuthRouter(db, config));

  // Protected Remote MCP Endpoints (Streamable HTTP)
  // - /mcp            -> Unified Super MCP (all enabled microservices, prefixed `<serviceId>__<tool>`)
  // - /mcp/:serviceId -> Scoped MCP for a single microservice (original tool names)
  const mcpAuth = createMcpAuthMiddleware(db, config);
  const mcpHandler = createMcpHttpHandler(gateway);
  app.post("/mcp", mcpAuth, mcpHandler);
  app.get("/mcp", mcpAuth, mcpHandler);
  app.delete("/mcp", mcpAuth, mcpHandler);
  app.post("/mcp/:serviceId", mcpAuth, mcpHandler);
  app.get("/mcp/:serviceId", mcpAuth, mcpHandler);
  app.delete("/mcp/:serviceId", mcpAuth, mcpHandler);

  // Authenticated Reverse Proxy for microservice web dashboards (`/apps/:serviceId/*`)
  app.use("/apps", createServiceProxyRouter(db, config));

  // Dashboard REST API
  app.use("/api", createApiRouter(db, gateway, config));

  // Static Web Dashboard
  const publicDir = path.resolve(__dirname, "../public");
  app.use(express.static(publicDir));

  return { app, db, gateway };
}
