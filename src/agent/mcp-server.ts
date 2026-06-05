import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadOrCreateWorld } from "../world";
import { registerTools } from "./tools";

// NB: stdout is the JSON-RPC channel for stdio MCP — all logs go to stderr.
const world = await loadOrCreateWorld();
const server = new McpServer({ name: "facet", version: "0.1.0" });
registerTools(server, world);

await server.connect(new StdioServerTransport());
console.error(
  `facet MCP server ready (stdio) — agent ${world.agent.did}`,
);
