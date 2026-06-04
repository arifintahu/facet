/** Throwaway: spawn the MCP server over stdio and drive it like a client. */
import fs from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

try {
  fs.rmSync("data/state.json");
} catch {
  /* fresh world */
}

const transport = new StdioClientTransport({
  command: "npx",
  args: ["tsx", "src/agent/mcp-server.ts"],
});
const client = new Client({ name: "smoke-mcp", version: "0.0.0" });
await client.connect(transport);

const tools = await client.listTools();
console.log("TOOLS:", tools.tools.map((t) => t.name).join(", "));

async function call(name: string, args: Record<string, unknown> = {}): Promise<string> {
  const r = await client.callTool({ name, arguments: args });
  const first = (r.content as Array<{ type: string; text?: string }>)[0];
  const txt = first && first.type === "text" && first.text ? first.text : JSON.stringify(r.content);
  console.log(`\n>>> ${name}(${JSON.stringify(args)})\n${txt}`);
  return txt;
}

await call("get_agent_identity");
await call("issue_data_token");
await call("request_purchase", { item: "Bottle of Whisky" });
const list = await call("list_data_tokens");
const jti = (JSON.parse(list) as Array<{ jti: string }>)[0]?.jti;
if (jti) {
  await call("revoke_data_token", { jti });
  await call("request_purchase", { item: "More whisky" });
}
await call("get_audit_log");

await client.close();
