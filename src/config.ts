import dotenv from "dotenv";
import path from "node:path";

dotenv.config();

export interface AppConfig {
  port: number;
  baseUrl: string;
  databasePath: string;
  encryptionKey: string;
  oauthClientId: string;
  oauthClientSecret: string;
  oauthAllowedRedirectUris: string[];
  dashboardPassword: string;
  dashboardSessionTtlMs: number;
  serviceTimeoutMs: number;
  manifestCacheTtlMs: number;
}

export function loadConfig(): AppConfig {
  const port = Number(process.env.PORT || 3000);
  const baseUrl = (process.env.BASE_URL || `http://localhost:${port}`).replace(/\/+$/, "");
  const allowedRaw = (process.env.OAUTH_ALLOWED_REDIRECT_URIS || "").trim();
  const oauthAllowedRedirectUris = allowedRaw
    ? allowedRaw
        .split(",")
        .map((u) => u.trim())
        .filter(Boolean)
    : [];

  return {
    port,
    baseUrl,
    databasePath: path.resolve(process.env.DATABASE_PATH || "./data/dino.db"),
    encryptionKey: process.env.ENCRYPTION_KEY || "",
    oauthClientId: (process.env.OAUTH_CLIENT_ID || "").trim(),
    oauthClientSecret: (process.env.OAUTH_CLIENT_SECRET || "").trim(),
    oauthAllowedRedirectUris,
    dashboardPassword: process.env.DASHBOARD_PASSWORD || "",
    dashboardSessionTtlMs: Number(process.env.DASHBOARD_SESSION_TTL_MS || 12 * 60 * 60 * 1000),
    serviceTimeoutMs: Number(process.env.SERVICE_TIMEOUT_MS || 60000),
    manifestCacheTtlMs: Number(process.env.MANIFEST_CACHE_TTL_MS || 30000),
  };
}
