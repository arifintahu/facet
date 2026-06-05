import { describe, it, expect } from "vitest";
import { randomUUID } from "node:crypto";
import { ethers } from "ethers";
import { newIssuerIdentity, newKeyIdentity, type KeyIdentity } from "../src/t3/identity";
import { issueIdentityCredential } from "../src/t3/issuer";
import { derivePresentation, buildPresentation } from "../src/t3/holder";
import { Passport } from "../src/agent/passport";
import { signDataToken } from "../src/agent/data-token";
import { Verifier } from "../src/verifier/verifier";
import { marketplacePolicy } from "../src/verifier/policy";
import { RevocationRegistry } from "../src/t3/revocation";
import { sessionMessage } from "../src/protocol";
import type {
  IdentityAttributes,
  SignedCredential,
  DataTokenPayload,
  PresentationEnvelope,
} from "../src/types";

const ATTRS: IdentityAttributes = {
  ageOver18: true,
  ageOver21: true,
  kycStatus: "passed",
  kycLevel: "tier2",
  birthDate: "1990-01-01",
  documentNumber: "X1234567",
  givenName: "Ada",
  familyName: "Lovelace",
  nationality: "GB",
  residenceCountry: "GB",
};
const REQUIRED = marketplacePolicy.requiredClaims; // ["ageOver18","kycStatus"]

async function setup() {
  const issuer = newIssuerIdentity();
  const user = newKeyIdentity();
  const agent = newKeyIdentity();
  const credential = await issueIdentityCredential(issuer, user.did, ATTRS);
  const revocation = new RevocationRegistry();
  const passport = new Passport({ user, agent, credential, revocation });
  const verifier = new Verifier(marketplacePolicy, revocation);
  return { issuer, user, agent, credential, revocation, passport, verifier };
}

/** Build a fully-formed envelope directly, for targeted verifier-side negatives. */
async function makeEnvelope(args: {
  credential: SignedCredential;
  user: KeyIdentity;
  agent: KeyIdentity;
  reveal: string[];
  challenge: string;
  aud?: string;
  exp?: number;
  scopeVerifier?: string;
}): Promise<PresentationEnvelope> {
  const { partial } = await derivePresentation(args.credential, args.reveal);
  const vp = buildPresentation(args.user.did, [partial]);
  const now = Math.floor(Date.now() / 1000);
  const payload: DataTokenPayload = {
    v: 1,
    jti: randomUUID(),
    iss: args.user.did,
    aud: args.aud ?? args.agent.did,
    scope: {
      reveal: args.reveal,
      verifier: args.scopeVerifier ?? "t3-marketplace",
      purpose: "age-restricted-purchase",
    },
    iat: now,
    exp: args.exp ?? now + 3600,
    usageLimit: 5,
  };
  const dataToken = await signDataToken(payload, args.user.privateKey);
  const agentSig = await new ethers.Wallet(args.agent.privateKey).signMessage(
    sessionMessage(args.challenge, vp),
  );
  return {
    item: "Cabernet Sauvignon",
    verifierId: "t3-marketplace",
    challenge: args.challenge,
    vp,
    dataToken,
    agentDid: args.agent.did,
    agentSig,
  };
}

describe("happy path", () => {
  it("approves the purchase with minimal disclosure and a clean audit chain", async () => {
    const { passport, verifier } = await setup();
    await passport.issueDataToken({
      reveal: REQUIRED,
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
      usageLimit: 2,
    });

    const offer = verifier.createChallenge();
    const env = await passport.preparePresentation({
      item: "Cabernet Sauvignon",
      verifierId: offer.verifierId,
      challenge: offer.challenge,
      requiredClaims: offer.requiredClaims,
    });
    const outcome = await verifier.evaluate(env);

    expect(outcome.approved).toBe(true);
    expect(outcome.orderId).toMatch(/^ORD-/);
    expect(outcome.disclosed.ageOver18).toBe(true);
    expect(outcome.disclosed.kycStatus).toBe("passed");
    // PII never disclosed.
    expect(outcome.disclosed.birthDate).toBeUndefined();
    expect(outcome.disclosed.documentNumber).toBeUndefined();

    // Audit chain intact and PII-free.
    expect(passport.audit.verifyChain()).toBe(true);
    const auditJson = JSON.stringify(passport.audit.all());
    expect(auditJson).not.toContain("1990-01-01");
    expect(auditJson).not.toContain("X1234567");
  });
});

describe("replay protection", () => {
  it("rejects re-use of a consumed challenge", async () => {
    const { passport, verifier } = await setup();
    await passport.issueDataToken({
      reveal: REQUIRED,
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
    });
    const offer = verifier.createChallenge();
    const env = await passport.preparePresentation({
      item: "Wine",
      verifierId: offer.verifierId,
      challenge: offer.challenge,
      requiredClaims: offer.requiredClaims,
    });
    expect((await verifier.evaluate(env)).approved).toBe(true);
    const replay = await verifier.evaluate(env);
    expect(replay.approved).toBe(false);
    expect(replay.reasons.join(" ")).toMatch(/replay/);
  });
});

describe("revocation", () => {
  it("verifier denies a revoked Data Token even with a fresh challenge", async () => {
    const { passport, verifier } = await setup();
    const token = await passport.issueDataToken({
      reveal: REQUIRED,
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
    });
    const offer = verifier.createChallenge();
    const env = await passport.preparePresentation({
      item: "Wine",
      verifierId: offer.verifierId,
      challenge: offer.challenge,
      requiredClaims: offer.requiredClaims,
    });
    passport.revokeDataToken(token.payload.jti, "user changed their mind");
    const outcome = await verifier.evaluate(env);
    expect(outcome.approved).toBe(false);
    expect(outcome.reasons.join(" ")).toMatch(/revoked/);
  });

  it("agent refuses to present after the grant is revoked", async () => {
    const { passport, verifier } = await setup();
    const token = await passport.issueDataToken({
      reveal: REQUIRED,
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
    });
    passport.revokeDataToken(token.payload.jti);
    const offer = verifier.createChallenge();
    await expect(
      passport.preparePresentation({
        item: "Wine",
        verifierId: offer.verifierId,
        challenge: offer.challenge,
        requiredClaims: offer.requiredClaims,
      }),
    ).rejects.toThrow(/No active Data Token/);
  });
});

describe("validity & scope", () => {
  it("verifier denies an expired Data Token", async () => {
    const { credential, user, agent, verifier } = await setup();
    const offer = verifier.createChallenge();
    const env = await makeEnvelope({
      credential,
      user,
      agent,
      reveal: REQUIRED,
      challenge: offer.challenge,
      exp: Math.floor(Date.now() / 1000) - 10,
    });
    const outcome = await verifier.evaluate(env);
    expect(outcome.approved).toBe(false);
    expect(outcome.reasons.join(" ")).toMatch(/expired/);
  });

  it("verifier denies a token addressed to a different agent", async () => {
    const { credential, user, agent, verifier } = await setup();
    const otherAgent = newKeyIdentity();
    const offer = verifier.createChallenge();
    // Token minted for `otherAgent`, but `agent` responds.
    const env = await makeEnvelope({
      credential,
      user,
      agent,
      reveal: REQUIRED,
      challenge: offer.challenge,
      aud: otherAgent.did,
    });
    const outcome = await verifier.evaluate(env);
    expect(outcome.approved).toBe(false);
    expect(outcome.reasons.join(" ")).toMatch(/audience mismatch/);
  });

  it("agent will not present for a verifier outside the grant scope", async () => {
    const { passport, verifier } = await setup();
    await passport.issueDataToken({
      reveal: REQUIRED,
      verifier: "some-other-shop",
      purpose: "age-restricted-purchase",
    });
    const offer = verifier.createChallenge();
    await expect(
      passport.preparePresentation({
        item: "Wine",
        verifierId: offer.verifierId,
        challenge: offer.challenge,
        requiredClaims: offer.requiredClaims,
      }),
    ).rejects.toThrow(/No active Data Token/);
  });

  it("agent will not present when the grant lacks a required claim", async () => {
    const { passport, verifier } = await setup();
    await passport.issueDataToken({
      reveal: ["ageOver18"], // missing kycStatus
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
    });
    const offer = verifier.createChallenge();
    await expect(
      passport.preparePresentation({
        item: "Wine",
        verifierId: offer.verifierId,
        challenge: offer.challenge,
        requiredClaims: offer.requiredClaims,
      }),
    ).rejects.toThrow(/No active Data Token/);
  });
});

describe("integrity & privacy guards", () => {
  it("rejects a tampered presentation (re-signed by the agent)", async () => {
    const { credential, user, agent, verifier } = await setup();
    const offer = verifier.createChallenge();
    const { partial } = await derivePresentation(credential, REQUIRED);
    (partial as unknown as { credentialSubject: Record<string, unknown> }).credentialSubject.ageOver18 = false;
    const vp = buildPresentation(user.did, [partial]);
    const now = Math.floor(Date.now() / 1000);
    const dataToken = await signDataToken(
      {
        v: 1,
        jti: randomUUID(),
        iss: user.did,
        aud: agent.did,
        scope: { reveal: REQUIRED, verifier: "t3-marketplace", purpose: "age-restricted-purchase" },
        iat: now,
        exp: now + 3600,
        usageLimit: 5,
      },
      user.privateKey,
    );
    // Re-sign over the tampered vp so the agent signature itself is valid.
    const agentSig = await new ethers.Wallet(agent.privateKey).signMessage(
      sessionMessage(offer.challenge, vp),
    );
    const env: PresentationEnvelope = {
      item: "Wine",
      verifierId: "t3-marketplace",
      challenge: offer.challenge,
      vp,
      dataToken,
      agentDid: agent.did,
      agentSig,
    };
    const outcome = await verifier.evaluate(env);
    expect(outcome.approved).toBe(false);
    expect(outcome.reasons.join(" ")).toMatch(/presentation invalid/);
  });

  it("privacy guard rejects a presentation that discloses PII", async () => {
    const { credential, user, agent, verifier } = await setup();
    const offer = verifier.createChallenge();
    const env = await makeEnvelope({
      credential,
      user,
      agent,
      reveal: [...REQUIRED, "birthDate"], // over-discloses
      challenge: offer.challenge,
    });
    const outcome = await verifier.evaluate(env);
    expect(outcome.approved).toBe(false);
    expect(outcome.reasons.join(" ")).toMatch(/forbidden claim 'birthDate'/);
  });
});

describe("multi-grant revocation", () => {
  it("revoking one grant leaves another usable; revoke-all denies", async () => {
    const { passport, verifier } = await setup();
    const t1 = await passport.issueDataToken({
      reveal: REQUIRED,
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
    });
    const t2 = await passport.issueDataToken({
      reveal: REQUIRED,
      verifier: "t3-marketplace",
      purpose: "age-restricted-purchase",
    });

    // Revoking only the first grant must NOT stop the agent — the second is still valid.
    passport.revokeDataToken(t1.payload.jti);
    const offer1 = verifier.createChallenge();
    const env = await passport.preparePresentation({
      item: "Wine",
      verifierId: offer1.verifierId,
      challenge: offer1.challenge,
      requiredClaims: offer1.requiredClaims,
    });
    expect(env.dataToken.payload.jti).toBe(t2.payload.jti); // fell back to the remaining grant
    expect((await verifier.evaluate(env)).approved).toBe(true);

    // Revoking ALL grants leaves the agent with no authority — it refuses to present.
    const revoked = passport.revokeAllDataTokens();
    expect(revoked).toContain(t2.payload.jti);
    const offer2 = verifier.createChallenge();
    await expect(
      passport.preparePresentation({
        item: "Wine",
        verifierId: offer2.verifierId,
        challenge: offer2.challenge,
        requiredClaims: offer2.requiredClaims,
      }),
    ).rejects.toThrow(/No active Data Token/);
  });
});
