import express, { type Router } from "express";
import { z } from "zod";
import {
  clearDashboardSessionCookie,
  createDashboardAuthMiddleware,
  setDashboardSessionCookie,
} from "../auth/oauth.js";
import type { AppConfig } from "../config.js";
import { timingSafeEqualStr } from "../core/crypto.js";
import { createRateLimiter } from "../core/rateLimit.js";
import type { ServiceGateway } from "../core/gateway.js";
import type { AppDatabase } from "../db/database.js";

function isAllowedServiceBaseUrl(urlStr: string): boolean {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    if (!host) return false;
    if (
      host === "metadata.google.internal" ||
      host.startsWith("169.254.") ||
      host.startsWith("fe80:")
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

const createServiceSchema = z.object({
  id: z.string().min(1).max(40),
  name: z.string().min(1).max(80),
  baseUrl: z.string().url(),
  description: z.string().max(240).optional(),
  enabled: z.boolean().optional(),
  hasDashboard: z.boolean().optional(),
  internalToken: z.string().optional(),
});

const updateServiceSchema = z.object({
  name: z.string().min(1).max(80).optional(),
  baseUrl: z.string().url().optional(),
  description: z.string().max(240).optional(),
  enabled: z.boolean().optional(),
  hasDashboard: z.boolean().optional(),
  internalToken: z.string().optional(),
});

const testServiceSchema = z.object({
  serviceId: z.string().optional(),
  baseUrl: z.string().url().optional(),
  internalToken: z.string().optional(),
});

export function createApiRouter(
  db: AppDatabase,
  gateway: ServiceGateway,
  config: AppConfig
): Router {
  const router = express.Router();

  const loginLimiter = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10, keyPrefix: "dash-login" });

  // Dashboard login / logout (sets HttpOnly cookie used by both /api/* and /apps/* proxy)
  router.post("/auth/login", loginLimiter, (req, res) => {
    const password = String((req.body as { password?: string })?.password || "");
    if (!config.dashboardPassword) {
      res.json({ ok: true, passwordRequired: false });
      return;
    }
    if (!timingSafeEqualStr(password, config.dashboardPassword)) {
      res.status(401).json({ error: "Senha incorreta" });
      return;
    }
    setDashboardSessionCookie(res, db, config);
    res.json({ ok: true, passwordRequired: true });
  });

  router.post("/auth/logout", (req, res) => {
    clearDashboardSessionCookie(req, res, db, config);
    res.json({ ok: true });
  });

  // Protect all remaining /api/* routes when DASHBOARD_PASSWORD is set
  router.use(createDashboardAuthMiddleware(db, config));

  router.get("/status", (_req, res) => {
    const oauthRestricted = Boolean(config.oauthClientId && config.oauthClientSecret);
    const services = db.listServices();
    res.json({
      mode: "dino_super_mcp",
      oauthRestricted,
      oauthClientId: oauthRestricted ? config.oauthClientId : null,
      dashboardPasswordEnabled: Boolean(config.dashboardPassword),
      mcpEndpoint: `${config.baseUrl}/mcp`,
      oauthMetadataUrl: `${config.baseUrl}/.well-known/oauth-protected-resource`,
      servicesCount: services.length,
      enabledServicesCount: services.filter((s) => s.enabled).length,
    });
  });

  // --- Microservices CRUD & Discovery ---
  router.get("/services", async (req, res) => {
    const refresh = req.query.refresh === "1" || req.query.refresh === "true";
    const services = await gateway.listServicesWithStatus(refresh);
    res.json({ services });
  });

  router.post("/services/test", async (req, res) => {
    const parsed = testServiceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Parâmetros inválidos", details: parsed.error.flatten() });
      return;
    }

    const existing = parsed.data.serviceId ? db.getServiceById(parsed.data.serviceId) : null;
    const baseUrl = parsed.data.baseUrl || existing?.baseUrl || "";
    const token =
      parsed.data.internalToken && parsed.data.internalToken.trim().length > 0
        ? parsed.data.internalToken.trim()
        : existing
          ? db.getServiceInternalToken(existing.id)
          : "";

    if (!baseUrl || !isAllowedServiceBaseUrl(baseUrl)) {
      res.status(400).json({ error: "URL base do microserviço inválida ou bloqueada" });
      return;
    }

    const probe = await gateway.probeService(baseUrl, token);
    if (!probe.healthy) {
      res.status(400).json({ error: probe.error || "Microserviço inacessível" });
      return;
    }
    res.json({ ok: true, manifest: probe.manifest });
  });

  router.post("/services", (req, res) => {
    const parsed = createServiceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Payload inválido", details: parsed.error.flatten() });
      return;
    }
    if (!isAllowedServiceBaseUrl(parsed.data.baseUrl)) {
      res.status(400).json({ error: "URL base do microserviço inválida ou bloqueada" });
      return;
    }
    try {
      const service = db.createService(parsed.data);
      gateway.invalidateCache(service.id);
      res.status(201).json({ service });
    } catch (err) {
      res.status(409).json({
        error: err instanceof Error ? err.message : "Não foi possível cadastrar o serviço (ID duplicado?)",
      });
    }
  });

  router.patch("/services/:id", (req, res) => {
    const parsed = updateServiceSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Payload inválido", details: parsed.error.flatten() });
      return;
    }
    if (parsed.data.baseUrl !== undefined && !isAllowedServiceBaseUrl(parsed.data.baseUrl)) {
      res.status(400).json({ error: "URL base do microserviço inválida ou bloqueada" });
      return;
    }
    const updated = db.updateService(req.params.id, parsed.data);
    if (!updated) {
      res.status(404).json({ error: "Microserviço não encontrado" });
      return;
    }
    gateway.invalidateCache(updated.id);
    res.json({ service: updated });
  });

  router.post("/services/:id/refresh", async (req, res) => {
    const svc = db.getServiceById(req.params.id);
    if (!svc) {
      res.status(404).json({ error: "Microserviço não encontrado" });
      return;
    }
    try {
      const manifest = await gateway.getManifest(svc, true);
      res.json({ ok: true, manifest });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : "Falha ao atualizar manifesto" });
    }
  });

  router.delete("/services/:id", (req, res) => {
    const deleted = db.deleteService(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: "Microserviço não encontrado" });
      return;
    }
    gateway.invalidateCache(req.params.id);
    res.json({ deleted: true });
  });

  // --- API Tokens & Kill Switch ---
  router.get("/tokens", (_req, res) => {
    res.json({ tokens: db.listApiTokens() });
  });

  router.post("/tokens", (req, res) => {
    const label = String((req.body as { label?: string })?.label || "Dino MCP Token");
    const created = db.createApiToken(label);
    res.status(201).json({
      id: created.record.id,
      label: created.record.label,
      tokenPrefix: created.record.tokenPrefix,
      token: created.rawToken,
      createdAt: created.record.createdAt,
    });
  });

  router.delete("/tokens/:id", (req, res) => {
    const ok = db.deleteApiToken(req.params.id);
    if (!ok) {
      res.status(404).json({ error: "Token não encontrado" });
      return;
    }
    res.json({ deleted: true });
  });

  router.post("/sessions/revoke-all", (_req, res) => {
    const summary = db.revokeAllSessions();
    res.json({ ok: true, ...summary });
  });

  // --- Global Audit Logs ---
  router.get("/audit-logs", (req, res) => {
    const limit = Math.min(Math.max(Number(req.query.limit || 50), 1), 200);
    res.json({ logs: db.listAuditLogs(limit) });
  });

  return router;
}
