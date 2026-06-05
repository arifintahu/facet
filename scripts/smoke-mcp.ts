/** Throwaway: spawn the MCP server over stdio and drive it like a client.
 *  Reproduces the multi-grant case and confirms the fixes (usedToken + revoke_all). */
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

// Two grants pile up (this is what happens across un-reset demo runs).
await call("issue_data_token");
await call("issue_data_token");

const buy1 = JSON.parse(await call("request_purchase", { item: "Bottle of Whisky" })) as {
  usedToken: string;
  approved: boolean;
};
console.log(`   -> approved with token ${buy1.usedToken}`);

// Revoke ONLY the grant just used — the agent should fall back to the other grant.
await call("revoke_data_token", { jti: buy1.usedToken });
const buy2 = JSON.parse(await call("request_purchase", { item: "Another bottle" })) as {
  approved: boolean;
};
console.log(buy2.approved ? "   -> still APPROVED via the OTHER grant (correct multi-grant behaviour)" : "   -> denied");

// Cut the agent off entirely.
await call("revoke_all_data_tokens");
const buy3 = JSON.parse(await call("request_purchase", { item: "One more" })) as { approved: boolean };
console.log(buy3.approved ? "   -> UNEXPECTED approve" : "   -> DENIED after revoke_all (expected)");

await client.close();
