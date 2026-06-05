import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { fetchHostedAgentDid } from "../t3/identity";
import { verifyVp, disclosedSubjectOf } from "../t3/verifier-core";
import { marketplacePolicy } from "../verifier/policy";
import { saveWorld, type World } from "../world";

function text(payload: unknown): CallToolResult {
  return {
    content: [
      { type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) },
    ],
  };
}

/**
 * Register the Facet agent tools on an MCP server. Any MCP client
 * (Claude Code / Desktop) can then give its agent a Terminal 3 verifiable
 * identity and transact with selective-disclosure credentials.
 */
export function registerTools(server: McpServer, world: World): void {
  server.registerTool(
    "get_agent_identity",
    {
      description:
        "Return the agent's verifiable identity (DID), the user it acts for, the issuer of its credential, and whether the hosted Terminal 3 network DID is reachable.",
      inputSchema: {},
    },
    async () => {
      const hosted = await fetchHostedAgentDid();
      return text({
        agentDid: world.agent.did,
        userDid: world.user.did,
        userFromSandboxToken: world.user.fromSandbox,
        issuerDid: world.issuer.did,
        credentialId: world.credential.id,
        hostedNetworkDid: hosted.ok ? hosted.did : `unavailable (status ${hosted.status ?? "n/a"})`,
      });
    },
  );

  server.registerTool(
    "get_marketplace_policy",
    {
      description:
        "Return the mock marketplace verifier's policy: which claims must be disclosed to authorize a purchase, and which claims are forbidden (PII).",
      inputSchema: {},
    },
    async () =>
      text({
        verifierId: marketplacePolicy.verifierId,
        purpose: marketplacePolicy.purpose,
        requiredClaims: marketplacePolicy.requiredClaims,
        forbiddenClaims: marketplacePolicy.forbiddenClaims ?? [],
      }),
  );

  server.registerTool(
    "list_data_tokens",
    {
      description:
        "List the user-signed Data Tokens currently authorizing this agent (scope, validity, usage, status).",
      inputSchema: {},
    },
    async () => text(world.passport.listDataTokens()),
  );

  server.registerTool(
    "issue_data_token",
    {
      description:
        "User authorizes the agent: signs a scoped, time-boxed, usage-limited, revocable Data Token permitting disclosure of specific claims to a verifier.",
      inputSchema: {
        reveal: z
          .array(z.string())
          .default(["ageOver18", "kycStatus"])
          .describe("claim names the agent may disclose under this grant"),
        verifier: z.string().default("t3-marketplace"),
        purpose: z.string().default("age-restricted-purchase"),
        ttlSeconds: z.number().int().positive().default(3600),
        usageLimit: z.number().int().positive().default(5),
      },
    },
    async (args) => {
      const token = await world.passport.issueDataToken({
        reveal: args.reveal,
        verifier: args.verifier,
        purpose: args.purpose,
        ttlSeconds: args.ttlSeconds,
        usageLimit: args.usageLimit,
      });
      saveWorld(world);
      return text({
        issued: token.payload.jti,
        scope: token.payload.scope,
        exp: token.payload.exp,
        signedBy: world.user.did,
      });
    },
  );

  server.registerTool(
    "request_purchase",
    {
      description:
        "Attempt a gated marketplace purchase. The agent derives a selective-disclosure proof (e.g. proving 'over 18 AND KYC-passed' WITHOUT revealing birthdate or ID number) under an active Data Token, binds it to the verifier's challenge, and submits it. Returns the approval decision and exactly what was disclosed.",
      inputSchema: { item: z.string().describe("the item the agent is trying to buy") },
    },
    async (args) => {
      const offer = world.verifier.createChallenge();
      try {
        const env = await world.passport.preparePresentation({
          item: args.item,
          verifierId: offer.verifierId,
          challenge: offer.challenge,
          requiredClaims: offer.requiredClaims,
        });
        const outcome = await world.verifier.evaluate(env);
        saveWorld(world);
        return text({
          item: args.item,
          approved: outcome.approved,
          orderId: outcome.orderId ?? null,
          usedToken: env.dataToken.payload.jti,
          disclosed: outcome.disclosed,
          reasons: outcome.reasons,
          note: "PII (birthDate, documentNumber, name) was never disclosed to the verifier.",
        });
      } catch (e) {
        saveWorld(world);
        return text({ item: args.item, approved: false, reason: (e as Error).message });
      }
    },
  );

  server.registerTool(
    "present_proof",
    {
      description:
        "Lower-level: derive a selective-disclosure presentation revealing only the named claims (authorized by an active Data Token) and cryptographically verify it. Shows the disclosed subject and the verdict — without making a purchase.",
      inputSchema: {
        reveal: z.array(z.string()).default(["ageOver18", "kycStatus"]),
        verifier: z.string().default("t3-marketplace"),
      },
    },
    async (args) => {
      const offer = world.verifier.createChallenge();
      try {
        const env = await world.passport.preparePresentation({
          item: "(proof only)",
          verifierId: args.verifier,
          challenge: offer.challenge,
          requiredClaims: args.reveal,
        });
        const res = await verifyVp(env.vp);
        saveWorld(world);
        return text({
          requested: args.reveal,
          usedToken: env.dataToken.payload.jti,
          disclosed: disclosedSubjectOf(env.vp),
          cryptographicallyValid: res.isValid,
          message: res.message,
        });
      } catch (e) {
        return text({ requested: args.reveal, error: (e as Error).message });
      }
    },
  );

  server.registerTool(
    "revoke_data_token",
    {
      description:
        "User revokes a previously issued Data Token by its jti. The agent can no longer use it and any verifier will reject it.",
      inputSchema: { jti: z.string().describe("the Data Token id to revoke") },
    },
    async (args) => {
      world.passport.revokeDataToken(args.jti, "revoked via MCP");
      saveWorld(world);
      return text({ revoked: args.jti });
    },
  );

  server.registerTool(
    "revoke_all_data_tokens",
    {
      description:
        "User revokes ALL of the agent's active Data Tokens at once — instantly cutting off the agent's authority. Every subsequent presentation is denied until a new grant is issued. Use this to fully de-authorize the agent.",
      inputSchema: {},
    },
    async () => {
      const revoked = world.passport.revokeAllDataTokens("revoked via MCP (all)");
      saveWorld(world);
      return text({ revokedCount: revoked.length, revoked });
    },
  );

  server.registerTool(
    "get_audit_log",
    {
      description:
        "Return the agent's tamper-evident, PII-free audit log and its hash-chain integrity status.",
      inputSchema: {},
    },
    async () =>
      text({ chainValid: world.passport.audit.verifyChain(), entries: world.passport.audit.all() }),
  );
}
