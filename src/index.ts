import { createApp } from "./app.js";
import { loadConfig } from "./config.js";

const config = loadConfig();
const { app } = createApp(config);

app.listen(config.port, () => {
  console.log(`Dino Super MCP Gateway running on http://127.0.0.1:${config.port}`);
  console.log(`  Public Base URL: ${config.baseUrl}`);
  console.log(`  Unified MCP:     ${config.baseUrl}/mcp`);
  console.log(`  Scoped MCP:      ${config.baseUrl}/mcp/<serviceId>`);
  console.log(`  Dashboard:       ${config.baseUrl}`);
});
