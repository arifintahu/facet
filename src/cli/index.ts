import fs from "node:fs";
import { Command } from "commander";
import { loadOrCreateWorld, saveWorld, createWorld, worldExists, type World } from "../world";
import { fetchHostedAgentDid } from "../t3/identity";
import { dataPath } from "../store";
import type { VerificationOutcome } from "../types";

const DEFAULT_REVEAL = ["ageOver18", "kycStatus"];

function short(did: string): string {
  return did.length > 32 ? `${did.slice(0, 22)}…${did.slice(-6)}` : did;
}

function printIdentities(world: World): void {
  console.log(`  user   ${short(world.user.did)}${world.user.fromSandbox ? "  (from T3 sandbox token)" : ""}`);
  console.log(`  agent  ${short(world.agent.did)}`);
  console.log(`  issuer ${short(world.issuer.did)}`);
}

async function runPurchase(world: World, item: string): Promise<VerificationOutcome | null> {
  const offer = world.verifier.createChallenge();
  try {
    const env = await world.passport.preparePresentation({
      item,
      verifierId: offer.verifierId,
      challenge: offer.challenge,
      requiredClaims: offer.requiredClaims,
    });
    return world.verifier.evaluate(env);
  } catch (e) {
    console.log(`  ⛔ agent declined to present: ${(e as Error).message}`);
    return null;
  }
}

function printOutcome(outcome: VerificationOutcome | null): void {
  if (!outcome) return;
  if (outcome.approved) {
    console.log(`  ✅ APPROVED — order ${outcome.orderId}`);
    console.log(`     disclosed: ${JSON.stringify(outcome.disclosed)}`);
  } else {
    console.log(`  ⛔ DENIED`);
    for (const r of outcome.reasons) console.log(`     - ${r}`);
  }
}

const program = new Command();
program
  .name("facet")
  .description("Facet — selective-disclosure identity for AI agents (Terminal 3 Agent Auth SDK)")
  .version("0.1.0");

program
  .command("setup")
  .description("Create or load the demo world (identities + verified credential)")
  .action(async () => {
    const world = await loadOrCreateWorld();
    console.log(world.created ? "Created a new world:" : "Loaded existing world:");
    printIdentities(world);
    console.log(`  credential ${world.credential.id} (held by user; contains PII that is never disclosed)`);
    const hosted = await fetchHostedAgentDid();
    console.log(
      `\n  hosted T3 API (GET /v1/did): ${
        hosted.ok ? `did ${hosted.did}` : `unavailable (status ${hosted.status ?? "n/a"}) — running fully local`
      }`,
    );
  });

program
  .command("status")
  .description("Show identities, Data Tokens, and revocations")
  .action(async () => {
    const world = await loadOrCreateWorld();
    printIdentities(world);
    const tokens = world.passport.listDataTokens();
    console.log(`\n  Data Tokens (${tokens.length}):`);
    for (const t of tokens) {
      console.log(
        `   • ${t.jti.slice(0, 8)} [${t.status}] reveal=${JSON.stringify(t.scope.reveal)} verifier=${t.scope.verifier} uses=${t.usesLeft}`,
      );
    }
    const revoked = world.revocation.list();
    if (revoked.length) console.log(`  Revoked: ${revoked.map((r) => r.id.slice(0, 8)).join(", ")}`);
  });

program
  .command("grant")
  .description("User signs a Data Token authorizing the agent to disclose claims")
  .option("--reveal <claims>", "comma-separated claim names", DEFAULT_REVEAL.join(","))
  .option("--verifier <id>", "verifier id this grant applies to", "t3-marketplace")
  .option("--purpose <text>", "purpose", "age-restricted-purchase")
  .option("--ttl <seconds>", "validity in seconds", "3600")
  .option("--uses <n>", "usage limit", "5")
  .action(async (opts: { reveal: string; verifier: string; purpose: string; ttl: string; uses: string }) => {
    const world = await loadOrCreateWorld();
    const token = await world.passport.issueDataToken({
      reveal: opts.reveal.split(",").map((s) => s.trim()),
      verifier: opts.verifier,
      purpose: opts.purpose,
      ttlSeconds: Number(opts.ttl),
      usageLimit: Number(opts.uses),
    });
    saveWorld(world);
    console.log(`Granted Data Token ${token.payload.jti}`);
    console.log(`  scope: ${JSON.stringify(token.payload.scope)}`);
    console.log(`  signed by user ${short(world.user.did)}`);
  });

program
  .command("buy <item>")
  .description("Agent attempts a gated purchase via selective disclosure")
  .action(async (item: string) => {
    const world = await loadOrCreateWorld();
    console.log(`Agent attempts to buy: ${item}`);
    const outcome = await runPurchase(world, item);
    printOutcome(outcome);
    saveWorld(world);
  });

program
  .command("revoke <jti>")
  .description("User revokes a Data Token")
  .action(async (jti: string) => {
    const world = await loadOrCreateWorld();
    world.passport.revokeDataToken(jti, "revoked via CLI");
    saveWorld(world);
    console.log(`Revoked ${jti}`);
  });

program
  .command("audit")
  .description("Print the tamper-evident audit log")
  .action(async () => {
    const world = await loadOrCreateWorld();
    for (const e of world.passport.audit.all()) {
      console.log(`  #${e.seq} ${e.ts} ${e.action} ${JSON.stringify(e.detail)}`);
    }
    console.log(`\n  chain integrity: ${world.passport.audit.verifyChain() ? "OK ✅" : "BROKEN ❌"}`);
  });

program
  .command("reset")
  .description("Delete the persisted world")
  .action(() => {
    const p = dataPath("state.json");
    if (fs.existsSync(p)) fs.rmSync(p);
    console.log(worldExists() ? "Reset failed" : "World reset.");
  });

program
  .command("demo")
  .description("Run the full scripted story end-to-end (ephemeral, deterministic)")
  .action(async () => {
    const hr = "─".repeat(64);
    console.log(`\n${hr}\n  FACET — SELECTIVE-DISCLOSURE AGENT DEMO (Terminal 3 Agent Auth SDK)\n${hr}`);

    console.log(`\n[1] Identities`);
    const world = await createWorld();
    printIdentities(world);

    console.log(`\n[2] Issuer issues a "T3 Verified Identity" credential to the user`);
    console.log(`    full credential holds: ageOver18, ageOver21, kycStatus, kycLevel,`);
    console.log(`    birthDate, documentNumber, givenName, familyName, nationality… (PII)`);
    console.log(`    → the PII stays with the user; the agent never receives it.`);

    console.log(`\n[3] User signs a Data Token authorizing the agent`);
    const token = await world.passport.issueDataToken({
      reveal: DEFAULT_REVEAL,
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
      ttlSeconds: 3600,
      usageLimit: 3,
    });
    console.log(`    jti=${token.payload.jti.slice(0, 8)} reveal=${JSON.stringify(token.payload.scope.reveal)} (scoped, revocable, usage-limited)`);

    console.log(`\n[4] Agent buys a bottle of Barolo (age + KYC gated)`);
    printOutcome(await runPurchase(world, "Bottle of Barolo"));
    console.log(`    ↳ note: birthDate / documentNumber / name were NOT disclosed.`);

    console.log(`\n[5] User revokes the grant`);
    world.passport.revokeDataToken(token.payload.jti, "demo revocation");
    console.log(`    revoked jti=${token.payload.jti.slice(0, 8)}`);

    console.log(`\n[6] Agent tries to buy again`);
    printOutcome(await runPurchase(world, "Another bottle"));

    console.log(`\n[7] Tamper-evident audit log`);
    for (const e of world.passport.audit.all()) {
      console.log(`    #${e.seq} ${e.action} ${JSON.stringify(e.detail)}`);
    }
    console.log(`    chain integrity: ${world.passport.audit.verifyChain() ? "OK ✅" : "BROKEN ❌"}`);
    console.log(`\n${hr}\n  Done.\n${hr}\n`);
  });

await program.parseAsync(process.argv);
