import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { decryptSecret, encryptSecret, resolveEncryptionKey } from "../core/crypto.js";
import type { AuditLogEntry, RegisteredService } from "../types.js";

export interface ApiTokenRecord {
  id: string;
  label: string;
  tokenPrefix: string;
  tokenHash: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface OAuthClientRecord {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  createdAt: string;
}

export interface OAuthCodeRecord {
  code: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scope: string;
  expiresAt: number;
}

export function hashSecret(secret: string): string {
  return crypto.createHash("sha256").update(secret).digest("hex");
}

export class AppDatabase {
  private db: DatabaseSync;
  private encryptionKey: Buffer;

  constructor(databasePath: string, encryptionKey = "") {
    if (databasePath !== ":memory:") {
      fs.mkdirSync(path.dirname(databasePath), { recursive: true });
    }
    this.encryptionKey = resolveEncryptionKey(encryptionKey, databasePath);
    this.db = new DatabaseSync(databasePath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS services (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        base_url TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        has_dashboard INTEGER NOT NULL DEFAULT 1,
        internal_token_encrypted TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS api_tokens (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        token_prefix TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        last_used_at TEXT
      );

      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_codes (
        code TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL,
        scope TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_tokens (
        access_token_hash TEXT PRIMARY KEY,
        refresh_token_hash TEXT NOT NULL UNIQUE,
        client_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS dashboard_sessions (
        token_hash TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        service_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        status TEXT NOT NULL,
        latency_ms INTEGER NOT NULL DEFAULT 0,
        summary TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );
    `);
  }

  // --- Microservices Registry ---

  private mapService(row: Record<string, unknown>): RegisteredService {
    return {
      id: String(row.id),
      name: String(row.name),
      baseUrl: String(row.base_url),
      description: String(row.description || ""),
      enabled: Number(row.enabled) === 1,
      hasInternalToken: Boolean(row.internal_token_encrypted),
      hasDashboard: Number(row.has_dashboard) === 1,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  listServices(): RegisteredService[] {
    const rows = this.db
      .prepare("SELECT * FROM services ORDER BY created_at ASC")
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapService(r));
  }

  getServiceById(id: string): RegisteredService | null {
    const row = this.db
      .prepare("SELECT * FROM services WHERE lower(id) = lower(?)")
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.mapService(row) : null;
  }

  getServiceInternalToken(id: string): string {
    const row = this.db
      .prepare("SELECT internal_token_encrypted FROM services WHERE lower(id) = lower(?)")
      .get(id) as { internal_token_encrypted?: string | null } | undefined;
    if (!row?.internal_token_encrypted) return "";
    try {
      return decryptSecret(row.internal_token_encrypted, this.encryptionKey);
    } catch {
      return "";
    }
  }

  createService(input: {
    id: string;
    name: string;
    baseUrl: string;
    description?: string;
    enabled?: boolean;
    hasDashboard?: boolean;
    internalToken?: string;
  }): RegisteredService {
    const cleanId = input.id.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "-");
    const now = new Date().toISOString();
    const cleanUrl = input.baseUrl.trim().replace(/\/+$/, "");
    const encryptedToken =
      input.internalToken && input.internalToken.trim().length > 0
        ? encryptSecret(input.internalToken.trim(), this.encryptionKey)
        : null;

    this.db
      .prepare(
        `INSERT INTO services
         (id, name, base_url, description, enabled, has_dashboard, internal_token_encrypted, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        cleanId,
        input.name.trim(),
        cleanUrl,
        (input.description || "").trim(),
        input.enabled === false ? 0 : 1,
        input.hasDashboard === false ? 0 : 1,
        encryptedToken,
        now,
        now
      );

    return this.getServiceById(cleanId)!;
  }

  updateService(
    id: string,
    patch: {
      name?: string;
      baseUrl?: string;
      description?: string;
      enabled?: boolean;
      hasDashboard?: boolean;
      internalToken?: string;
    }
  ): RegisteredService | null {
    const existing = this.getServiceById(id);
    if (!existing) return null;

    const name = patch.name !== undefined ? patch.name.trim() : existing.name;
    const baseUrl = patch.baseUrl !== undefined ? patch.baseUrl.trim().replace(/\/+$/, "") : existing.baseUrl;
    const description = patch.description !== undefined ? patch.description.trim() : existing.description;
    const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled ? 1 : 0;
    const hasDashboard =
      patch.hasDashboard !== undefined ? (patch.hasDashboard ? 1 : 0) : existing.hasDashboard ? 1 : 0;
    const now = new Date().toISOString();

    if (patch.internalToken !== undefined && patch.internalToken.trim().length > 0) {
      const encrypted = encryptSecret(patch.internalToken.trim(), this.encryptionKey);
      this.db
        .prepare(
          `UPDATE services
           SET name = ?, base_url = ?, description = ?, enabled = ?, has_dashboard = ?, internal_token_encrypted = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(name, baseUrl, description, enabled, hasDashboard, encrypted, now, existing.id);
    } else {
      this.db
        .prepare(
          `UPDATE services
           SET name = ?, base_url = ?, description = ?, enabled = ?, has_dashboard = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(name, baseUrl, description, enabled, hasDashboard, now, existing.id);
    }

    return this.getServiceById(existing.id);
  }

  deleteService(id: string): boolean {
    const result = this.db.prepare("DELETE FROM services WHERE lower(id) = lower(?)").run(id);
    return Number(result.changes) > 0;
  }

  // --- API Tokens ---

  createApiToken(label: string): { record: ApiTokenRecord; rawToken: string } {
    const id = crypto.randomUUID();
    const rawToken = `dino_live_${crypto.randomBytes(24).toString("hex")}`;
    const tokenPrefix = rawToken.slice(0, 16);
    const tokenHash = hashSecret(rawToken);
    const createdAt = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO api_tokens (id, label, token_prefix, token_hash, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, NULL)`
      )
      .run(id, label.trim() || "Dino MCP Token", tokenPrefix, tokenHash, createdAt);

    return {
      rawToken,
      record: { id, label: label.trim() || "Dino MCP Token", tokenPrefix, tokenHash, createdAt, lastUsedAt: null },
    };
  }

  listApiTokens(): Array<Omit<ApiTokenRecord, "tokenHash">> {
    const rows = this.db
      .prepare("SELECT id, label, token_prefix, created_at, last_used_at FROM api_tokens ORDER BY created_at DESC")
      .all() as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: String(r.id),
      label: String(r.label),
      tokenPrefix: String(r.token_prefix),
      createdAt: String(r.created_at),
      lastUsedAt: r.last_used_at ? String(r.last_used_at) : null,
    }));
  }

  verifyApiToken(rawToken: string): boolean {
    const tokenHash = hashSecret(rawToken);
    const row = this.db
      .prepare("SELECT id FROM api_tokens WHERE token_hash = ?")
      .get(tokenHash) as { id: string } | undefined;
    if (!row) return false;
    this.db.prepare("UPDATE api_tokens SET last_used_at = ? WHERE id = ?").run(new Date().toISOString(), row.id);
    return true;
  }

  deleteApiToken(id: string): boolean {
    const result = this.db.prepare("DELETE FROM api_tokens WHERE id = ?").run(id);
    return Number(result.changes) > 0;
  }

  revokeAllSessions(): {
    revokedApiTokens: number;
    revokedOAuthTokens: number;
    revokedDashboardSessions: number;
  } {
    const apiRes = this.db.prepare("DELETE FROM api_tokens").run();
    const oauthRes = this.db.prepare("DELETE FROM oauth_tokens").run();
    const dashRes = this.db.prepare("DELETE FROM dashboard_sessions").run();
    this.db.prepare("DELETE FROM oauth_codes").run();
    return {
      revokedApiTokens: Number(apiRes.changes),
      revokedOAuthTokens: Number(oauthRes.changes),
      revokedDashboardSessions: Number(dashRes.changes),
    };
  }

  // --- Dashboard Sessions ---

  createDashboardSession(ttlMs: number): string {
    this.pruneExpiredAuthRecords();
    const rawToken = `dino_sess_${crypto.randomBytes(32).toString("hex")}`;
    const expiresAt = Date.now() + Math.max(ttlMs, 60_000);
    this.db
      .prepare("INSERT INTO dashboard_sessions (token_hash, expires_at, created_at) VALUES (?, ?, ?)")
      .run(hashSecret(rawToken), expiresAt, new Date().toISOString());
    return rawToken;
  }

  verifyDashboardSession(rawToken: string): boolean {
    if (!rawToken) return false;
    const hash = hashSecret(rawToken);
    const row = this.db
      .prepare("SELECT expires_at FROM dashboard_sessions WHERE token_hash = ?")
      .get(hash) as { expires_at: number } | undefined;
    if (!row) return false;
    if (Date.now() > row.expires_at) {
      this.db.prepare("DELETE FROM dashboard_sessions WHERE token_hash = ?").run(hash);
      return false;
    }
    return true;
  }

  revokeDashboardSession(rawToken: string): void {
    if (!rawToken) return;
    this.db.prepare("DELETE FROM dashboard_sessions WHERE token_hash = ?").run(hashSecret(rawToken));
  }

  pruneExpiredAuthRecords(): void {
    const now = Date.now();
    this.db.prepare("DELETE FROM dashboard_sessions WHERE expires_at < ?").run(now);
    this.db.prepare("DELETE FROM oauth_codes WHERE expires_at < ?").run(now);
    this.db.prepare("DELETE FROM oauth_tokens WHERE expires_at < ?").run(now);
  }

  // --- OAuth 2.1 Storage ---

  registerOAuthClient(clientName: string, redirectUris: string[]): OAuthClientRecord {
    const clientId = `dino_${crypto.randomBytes(16).toString("hex")}`;
    const createdAt = new Date().toISOString();
    this.db
      .prepare("INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)")
      .run(clientId, clientName || "MCP Client", JSON.stringify(redirectUris), createdAt);
    return { clientId, clientName: clientName || "MCP Client", redirectUris, createdAt };
  }

  getOAuthClient(clientId: string): OAuthClientRecord | null {
    const row = this.db
      .prepare("SELECT * FROM oauth_clients WHERE client_id = ?")
      .get(clientId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      clientId: String(row.client_id),
      clientName: String(row.client_name),
      redirectUris: JSON.parse(String(row.redirect_uris)) as string[],
      createdAt: String(row.created_at),
    };
  }

  saveOAuthCode(record: OAuthCodeRecord): void {
    this.db
      .prepare(
        `INSERT INTO oauth_codes (code, client_id, redirect_uri, code_challenge, code_challenge_method, scope, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.code,
        record.clientId,
        record.redirectUri,
        record.codeChallenge,
        record.codeChallengeMethod,
        record.scope,
        record.expiresAt
      );
  }

  consumeOAuthCode(code: string): OAuthCodeRecord | null {
    const row = this.db
      .prepare("SELECT * FROM oauth_codes WHERE code = ?")
      .get(code) as Record<string, unknown> | undefined;
    if (!row) return null;
    this.db.prepare("DELETE FROM oauth_codes WHERE code = ?").run(code);

    const record: OAuthCodeRecord = {
      code: String(row.code),
      clientId: String(row.client_id),
      redirectUri: String(row.redirect_uri),
      codeChallenge: String(row.code_challenge),
      codeChallengeMethod: String(row.code_challenge_method),
      scope: String(row.scope),
      expiresAt: Number(row.expires_at),
    };
    if (Date.now() > record.expiresAt) return null;
    return record;
  }

  issueOAuthToken(clientId: string, scope: string): {
    accessToken: string;
    refreshToken: string;
    expiresIn: number;
  } {
    this.pruneExpiredAuthRecords();
    const accessToken = `dino_o_${crypto.randomBytes(32).toString("hex")}`;
    const refreshToken = `dino_r_${crypto.randomBytes(32).toString("hex")}`;
    const expiresIn = 3600;
    const expiresAt = Date.now() + expiresIn * 1000;

    this.db
      .prepare(
        `INSERT INTO oauth_tokens (access_token_hash, refresh_token_hash, client_id, scope, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(
        hashSecret(accessToken),
        hashSecret(refreshToken),
        clientId,
        scope,
        expiresAt,
        new Date().toISOString()
      );

    return { accessToken, refreshToken, expiresIn };
  }

  verifyOAuthAccessToken(rawToken: string): boolean {
    const row = this.db
      .prepare("SELECT expires_at FROM oauth_tokens WHERE access_token_hash = ?")
      .get(hashSecret(rawToken)) as { expires_at: number } | undefined;
    if (!row) return false;
    return Date.now() <= row.expires_at;
  }

  rotateOAuthRefreshToken(rawRefreshToken: string, clientId: string): {
    accessToken: string;
    refreshToken: string;
    expiresIn: number;
    scope: string;
  } | null {
    const hash = hashSecret(rawRefreshToken);
    const row = this.db
      .prepare("SELECT client_id, scope FROM oauth_tokens WHERE refresh_token_hash = ?")
      .get(hash) as { client_id: string; scope: string } | undefined;
    if (!row || row.client_id !== clientId) return null;

    this.db.prepare("DELETE FROM oauth_tokens WHERE refresh_token_hash = ?").run(hash);
    const issued = this.issueOAuthToken(clientId, row.scope);
    return { ...issued, scope: row.scope };
  }

  // --- Global Audit Logs ---

  logAudit(entry: Omit<AuditLogEntry, "id" | "createdAt">): void {
    this.db
      .prepare(
        `INSERT INTO audit_logs (id, service_id, tool_name, status, latency_ms, summary, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        crypto.randomUUID(),
        entry.serviceId,
        entry.toolName,
        entry.status,
        entry.latencyMs,
        entry.summary,
        new Date().toISOString()
      );
  }

  listAuditLogs(limit = 50): AuditLogEntry[] {
    const rows = this.db
      .prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?")
      .all(limit) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: String(r.id),
      serviceId: String(r.service_id),
      toolName: String(r.tool_name),
      status: r.status === "error" ? "error" : "ok",
      latencyMs: Number(r.latency_ms),
      summary: String(r.summary || ""),
      createdAt: String(r.created_at),
    }));
  }

  close(): void {
    this.db.close();
  }
}
