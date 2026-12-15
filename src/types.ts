export interface ServiceToolManifest {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  readOnly?: boolean;
}

export interface ServiceManifest {
  id: string;
  name: string;
  description: string;
  version: string;
  readOnly?: boolean;
  hasDashboard?: boolean;
  tools: ServiceToolManifest[];
}

export interface RegisteredService {
  id: string;
  name: string;
  baseUrl: string;
  description: string;
  enabled: boolean;
  hasInternalToken: boolean;
  hasDashboard: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface ServiceWithStatus extends RegisteredService {
  endpoint: string;
  dashboardProxyUrl: string | null;
  healthy: boolean;
  manifest?: ServiceManifest;
  error?: string;
}

export interface ToolCallResponse {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
}

export interface AuditLogEntry {
  id: string;
  serviceId: string;
  toolName: string;
  status: "ok" | "error";
  latencyMs: number;
  summary: string;
  createdAt: string;
}
