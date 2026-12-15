import crypto from "node:crypto";
import type { AppConfig } from "../config.js";
import type { AppDatabase } from "../db/database.js";
import type {
  RegisteredService,
  ServiceManifest,
  ServiceWithStatus,
  ToolCallResponse,
} from "../types.js";

interface CachedManifest {
  manifest: ServiceManifest;
  fetchedAt: number;
}

export interface AggregatedTool {
  name: string;
  originalName: string;
  serviceId: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

/**
 * Central microservice gateway implementing Dino Service Contract v1:
 * - GET  <service>/health
 * - GET  <service>/internal/manifest
 * - POST <service>/internal/tools/:toolName
 */
export class ServiceGateway {
  private manifestCache = new Map<string, CachedManifest>();

  constructor(
    private db: AppDatabase,
    private config: AppConfig
  ) {}

  invalidateCache(serviceId?: string): void {
    if (serviceId) {
      this.manifestCache.delete(serviceId.toLowerCase());
    } else {
      this.manifestCache.clear();
    }
  }

  private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.serviceTimeoutMs);
    try {
      return await fetch(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  async probeService(baseUrl: string, internalToken = ""): Promise<{
    healthy: boolean;
    manifest?: ServiceManifest;
    error?: string;
  }> {
    const cleanUrl = baseUrl.trim().replace(/\/+$/, "");
    const headers: Record<string, string> = { Accept: "application/json" };
    if (internalToken) {
      headers["X-Internal-Token"] = internalToken;
    }

    try {
      const res = await this.fetchWithTimeout(`${cleanUrl}/internal/manifest`, {
        method: "GET",
        headers,
      });
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        return {
          healthy: false,
          error: `HTTP ${res.status} em /internal/manifest${text ? `: ${text.slice(0, 120)}` : ""}`,
        };
      }
      const manifest = (await res.json()) as ServiceManifest;
      if (!manifest || !Array.isArray(manifest.tools)) {
        return { healthy: false, error: "Manifesto inválido (campo 'tools' ausente)" };
      }
      return { healthy: true, manifest };
    } catch (err) {
      return {
        healthy: false,
        error: err instanceof Error ? err.message : "Falha ao conectar no microserviço",
      };
    }
  }

  async getManifest(service: RegisteredService, forceRefresh = false): Promise<ServiceManifest> {
    const key = service.id.toLowerCase();
    const cached = this.manifestCache.get(key);
    if (!forceRefresh && cached && Date.now() - cached.fetchedAt < this.config.manifestCacheTtlMs) {
      return cached.manifest;
    }

    const token = this.db.getServiceInternalToken(service.id);
    const probe = await this.probeService(service.baseUrl, token);
    if (!probe.healthy || !probe.manifest) {
      throw new Error(probe.error || `Serviço '${service.id}' indisponível`);
    }

    this.manifestCache.set(key, { manifest: probe.manifest, fetchedAt: Date.now() });
    return probe.manifest;
  }

  async listServicesWithStatus(forceRefresh = false): Promise<ServiceWithStatus[]> {
    const services = this.db.listServices();
    const settled = await Promise.all(
      services.map(async (svc): Promise<ServiceWithStatus> => {
        const endpoint = `${this.config.baseUrl}/mcp/${svc.id}`;
        const dashboardProxyUrl = svc.hasDashboard ? `${this.config.baseUrl}/apps/${svc.id}/` : null;
        try {
          const manifest = await this.getManifest(svc, forceRefresh);
          return {
            ...svc,
            endpoint,
            dashboardProxyUrl,
            healthy: true,
            manifest,
          };
        } catch (err) {
          return {
            ...svc,
            endpoint,
            dashboardProxyUrl,
            healthy: false,
            error: err instanceof Error ? err.message : String(err),
          };
        }
      })
    );
    return settled;
  }

  /**
   * Lists MCP tools for either:
   * - Unified Super MCP (`onlyServiceId === undefined`): prefixes each tool as `<serviceId>__<toolName>`
   * - Scoped service MCP (`onlyServiceId` provided): keeps original `<toolName>`
   */
  async listTools(onlyServiceId?: string): Promise<{
    ok: true;
    tools: AggregatedTool[];
  } | {
    ok: false;
    reason: "not_found" | "disabled";
  }> {
    if (onlyServiceId) {
      const svc = this.db.getServiceById(onlyServiceId);
      if (!svc) return { ok: false, reason: "not_found" };
      if (!svc.enabled) return { ok: false, reason: "disabled" };

      const manifest = await this.getManifest(svc);
      return {
        ok: true,
        tools: manifest.tools.map((t) => ({
          name: t.name,
          originalName: t.name,
          serviceId: svc.id,
          description: t.description,
          inputSchema: t.inputSchema || { type: "object", properties: {} },
        })),
      };
    }

    const enabledServices = this.db.listServices().filter((s) => s.enabled);
    const settled = await Promise.allSettled(
      enabledServices.map(async (svc) => {
        const manifest = await this.getManifest(svc);
        return { svc, manifest };
      })
    );

    const tools: AggregatedTool[] = [];
    for (const item of settled) {
      if (item.status !== "fulfilled") continue;
      const { svc, manifest } = item.value;
      for (const t of manifest.tools) {
        tools.push({
          name: `${svc.id}__${t.name}`,
          originalName: t.name,
          serviceId: svc.id,
          description: `[${svc.name}] ${t.description}`,
          inputSchema: t.inputSchema || { type: "object", properties: {} },
        });
      }
    }

    return { ok: true, tools };
  }

  async callTool(
    toolName: string,
    args: Record<string, unknown>,
    onlyServiceId?: string
  ): Promise<ToolCallResponse> {
    const start = Date.now();
    let targetServiceId = onlyServiceId;
    let remoteToolName = toolName;

    if (!targetServiceId) {
      const sep = toolName.indexOf("__");
      if (sep === -1) {
        return {
          content: [{ type: "text", text: `Tool '${toolName}' inválida: esperado formato <servico>__<tool>.` }],
          isError: true,
        };
      }
      targetServiceId = toolName.slice(0, sep);
      remoteToolName = toolName.slice(sep + 2);
    }

    const svc = this.db.getServiceById(targetServiceId);
    if (!svc) {
      return {
        content: [{ type: "text", text: `Microserviço '${targetServiceId}' não encontrado.` }],
        isError: true,
      };
    }
    if (!svc.enabled) {
      return {
        content: [{ type: "text", text: `Microserviço '${svc.id}' está desativado no dino-mcp.` }],
        isError: true,
      };
    }

    const token = this.db.getServiceInternalToken(svc.id);
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (token) {
      headers["X-Internal-Token"] = token;
    }

    const requestId = `req_${crypto.randomBytes(6).toString("hex")}`;
    try {
      const res = await this.fetchWithTimeout(
        `${svc.baseUrl}/internal/tools/${encodeURIComponent(remoteToolName)}`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            args: args || {},
            context: { requestId, caller: "dino-mcp" },
          }),
        }
      );

      const rawText = await res.text();
      let parsed: ToolCallResponse;
      try {
        const json = JSON.parse(rawText) as Partial<ToolCallResponse> & { result?: unknown; error?: string };
        if (Array.isArray(json.content)) {
          parsed = { content: json.content, isError: Boolean(json.isError) || !res.ok };
        } else if (json.result !== undefined) {
          parsed = {
            content: [
              {
                type: "text",
                text: typeof json.result === "string" ? json.result : JSON.stringify(json.result, null, 2),
              },
            ],
            isError: !res.ok,
          };
        } else {
          parsed = {
            content: [{ type: "text", text: json.error || rawText }],
            isError: !res.ok,
          };
        }
      } catch {
        parsed = {
          content: [{ type: "text", text: rawText || `HTTP ${res.status}` }],
          isError: !res.ok,
        };
      }

      this.db.logAudit({
        serviceId: svc.id,
        toolName: remoteToolName,
        status: parsed.isError ? "error" : "ok",
        latencyMs: Date.now() - start,
        summary: `req=${requestId} keys=${Object.keys(args || {}).join(",") || "-"}`,
      });

      return parsed;
    } catch (err) {
      const message = err instanceof Error ? err.message : "Erro ao chamar microserviço";
      this.db.logAudit({
        serviceId: svc.id,
        toolName: remoteToolName,
        status: "error",
        latencyMs: Date.now() - start,
        summary: `req=${requestId} err=${message.slice(0, 100)}`,
      });
      return {
        content: [{ type: "text", text: `Erro de comunicação com '${svc.id}': ${message}` }],
        isError: true,
      };
    }
  }
}
