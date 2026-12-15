import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { Request, Response } from "express";
import type { ServiceGateway } from "../core/gateway.js";

/**
 * Creates a stateless low-level MCP Server backed by ServiceGateway.
 * Dynamically forwards JSON Schema tools from registered REST microservices.
 */
export function createGatewayMcpServer(gateway: ServiceGateway, onlyServiceId?: string): Server {
  const server = new Server(
    {
      name: onlyServiceId ? `dino-mcp-${onlyServiceId}` : "dino-mcp",
      version: "0.1.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const listed = await gateway.listTools(onlyServiceId);
    if (!listed.ok) {
      return { tools: [] };
    }
    return {
      tools: listed.tools.map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: t.inputSchema,
      })),
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = (request.params.arguments || {}) as Record<string, unknown>;
    const result = await gateway.callTool(toolName, args, onlyServiceId);
    return {
      content: result.content.map((c) => ({
        type: "text" as const,
        text: c.text,
      })),
      isError: result.isError,
    };
  });

  return server;
}

/**
 * Express handler for Streamable HTTP MCP requests on `/mcp` and `/mcp/:serviceId`.
 */
export function createMcpHttpHandler(gateway: ServiceGateway) {
  return async (req: Request, res: Response): Promise<void> => {
    const serviceId = typeof req.params?.serviceId === "string" ? req.params.serviceId : undefined;

    if (serviceId) {
      const check = await gateway.listTools(serviceId).catch(() => null);
      if (check && !check.ok) {
        const status = check.reason === "disabled" ? 403 : 404;
        res.status(status).json({
          jsonrpc: "2.0",
          error: {
            code: -32001,
            message:
              check.reason === "disabled"
                ? `Microserviço '${serviceId}' está desativado no dino-mcp.`
                : `Microserviço '${serviceId}' não encontrado no dino-mcp.`,
          },
          id: null,
        });
        return;
      }
    }

    const server = createGatewayMcpServer(gateway, serviceId);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });

    res.on("close", () => {
      void transport.close();
      void server.close();
    });

    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: {
            code: -32603,
            message: error instanceof Error ? error.message : "Internal MCP gateway error",
          },
          id: null,
        });
      }
    }
  };
}
