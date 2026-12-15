import express, { type Router } from "express";
import type { AppConfig } from "../config.js";
import { isDashboardAuthenticated } from "../auth/oauth.js";
import type { AppDatabase } from "../db/database.js";

/**
 * Authenticated reverse proxy for microservice web dashboards:
 * `/apps/:serviceId/*` -> `<service.baseUrl>/*`
 * Protected by dino-mcp's DASHBOARD_PASSWORD session cookie or header.
 */
export function createServiceProxyRouter(db: AppDatabase, config: AppConfig): Router {
  const router = express.Router();

  router.use("/:serviceId", async (req, res) => {
    if (!isDashboardAuthenticated(req, db, config)) {
      if (req.headers.accept?.includes("text/html")) {
        res.redirect("/?login=1");
        return;
      }
      res.status(401).json({ error: "Dashboard authentication required" });
      return;
    }

    const serviceId = req.params.serviceId;
    const svc = db.getServiceById(serviceId);
    if (!svc) {
      res.status(404).send(`Microserviço '${serviceId}' não encontrado.`);
      return;
    }
    if (!svc.hasDashboard) {
      res.status(404).send(`Microserviço '${serviceId}' não expõe dashboard web.`);
      return;
    }

    // Ensure trailing slash on bare `/apps/:serviceId` so relative paths in sub-dashboards resolve cleanly
    if (req.originalUrl === `/apps/${serviceId}`) {
      res.redirect(302, `/apps/${serviceId}/`);
      return;
    }

    const subPath = req.url || "/";
    const targetUrl = `${svc.baseUrl}${subPath}`;

    const forwardHeaders: Record<string, string> = {};
    for (const [key, val] of Object.entries(req.headers)) {
      const lower = key.toLowerCase();
      if (
        lower === "host" ||
        lower === "connection" ||
        lower === "content-length" ||
        lower === "cookie" ||
        lower === "authorization" ||
        lower === "x-internal-token" ||
        lower === "x-dashboard-password" ||
        lower === "accept-encoding"
      ) {
        continue;
      }
      if (typeof val === "string") {
        forwardHeaders[key] = val;
      } else if (Array.isArray(val)) {
        forwardHeaders[key] = val.join(", ");
      }
    }
    forwardHeaders["x-forwarded-prefix"] = `/apps/${serviceId}`;

    const hasBody = !["GET", "HEAD"].includes(req.method.toUpperCase());
    let body: string | undefined;
    if (hasBody && req.body !== undefined) {
      body = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
      if (!forwardHeaders["content-type"]) {
        forwardHeaders["content-type"] = "application/json";
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.serviceTimeoutMs);
    try {
      const upstream = await fetch(targetUrl, {
        method: req.method,
        headers: forwardHeaders,
        body,
        redirect: "manual",
        signal: controller.signal,
      });

      res.status(upstream.status);
      upstream.headers.forEach((value, key) => {
        const lower = key.toLowerCase();
        if (lower === "transfer-encoding" || lower === "content-encoding" || lower === "connection" || lower === "set-cookie") {
          return;
        }
        res.setHeader(key, value);
      });

      const buf = Buffer.from(await upstream.arrayBuffer());
      res.send(buf);
    } catch (err) {
      res.status(502).json({
        error: `Falha ao conectar no dashboard de '${serviceId}': ${
          err instanceof Error ? err.message : String(err)
        }`,
      });
    } finally {
      clearTimeout(timer);
    }
  });

  return router;
}
