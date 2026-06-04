import { randomBytes } from "node:crypto";
import { ethers } from "ethers";
import { verifyVp, disclosedSubjectOf } from "../t3/verifier-core";
import { verifyDataTokenSig } from "../agent/data-token";
import { RevocationRegistry } from "../t3/revocation";
import { sessionMessage, addressFromDid } from "../protocol";
import type { Policy } from "./policy";
import type { PresentationEnvelope, VerificationOutcome } from "../types";

const nowSec = (): number => Math.floor(Date.now() / 1000);

export interface ChallengeOffer {
  challenge: string;
  verifierId: string;
  requiredClaims: string[];
  purpose: string;
}

/**
 * A relying party (mock marketplace). Issues one-time challenges and decides
 * whether to authorize an action, enforcing — independently of the agent —
 * every security property: fresh challenge, user-signed Data Token, agent
 * proof-of-possession, validity window, revocation, scope, cryptographic
 * verification of the selective disclosure, policy predicates, and a PII guard.
 */
export class Verifier {
  private readonly challenges = new Map<string, { exp: number; used: boolean }>();

  constructor(
    private readonly policy: Policy,
    private readonly revocation: RevocationRegistry,
  ) {}

  get verifierId(): string {
    return this.policy.verifierId;
  }

  createChallenge(ttlSeconds = 300): ChallengeOffer {
    const challenge = randomBytes(16).toString("hex");
    this.challenges.set(challenge, { exp: nowSec() + ttlSeconds, used: false });
    return {
      challenge,
      verifierId: this.policy.verifierId,
      requiredClaims: this.policy.requiredClaims,
      purpose: this.policy.purpose,
    };
  }

  /** Revoke a grant by jti, authorized by the user's signature over "revoke:<jti>". */
  revokeByUser(jti: string, userDid: string, signature: string): boolean {
    try {
      const signer = ethers.verifyMessage(`revoke:${jti}`, signature);
      const expected = addressFromDid(userDid);
      if (!expected || signer.toLowerCase() !== expected.toLowerCase()) return false;
      this.revocation.revoke(jti, "user-revoked");
      return true;
    } catch {
      return false;
    }
  }

  async evaluate(env: PresentationEnvelope): Promise<VerificationOutcome> {
    const reasons: string[] = [];
    const disclosed = disclosedSubjectOf(env.vp);

    // 1. Challenge must be known, unused, and unexpired (freshness + replay).
    const ch = this.challenges.get(env.challenge);
    if (!ch) reasons.push("unknown or missing challenge");
    else if (ch.used) reasons.push("challenge already used (replay)");
    else if (ch.exp < nowSec()) reasons.push("challenge expired");

    // 2. Data Token must be validly signed by the user it names.
    if (!verifyDataTokenSig(env.dataToken).ok) reasons.push("data token signature invalid");

    // 3. Token must be addressed to the responding agent.
    if (env.dataToken.payload.aud !== env.agentDid) reasons.push("data token audience mismatch");

    // 4. Agent must prove control of its key over this challenge + presentation.
    try {
      const signer = ethers.verifyMessage(sessionMessage(env.challenge, env.vp), env.agentSig);
      const agentAddr = addressFromDid(env.agentDid);
      if (!agentAddr || signer.toLowerCase() !== agentAddr.toLowerCase()) {
        reasons.push("agent session signature mismatch");
      }
    } catch {
      reasons.push("agent session signature invalid");
    }

    // 5. Validity window, revocation, and verifier/purpose scope.
    if (env.dataToken.payload.exp < nowSec()) reasons.push("data token expired");
    if (this.revocation.isRevoked(env.dataToken.payload.jti)) reasons.push("data token revoked");
    const scopeVerifier = env.dataToken.payload.scope.verifier;
    if (scopeVerifier !== "*" && scopeVerifier !== this.policy.verifierId) {
      reasons.push("data token not valid for this verifier");
    }
    if (env.dataToken.payload.scope.purpose !== this.policy.purpose) {
      reasons.push("data token purpose mismatch");
    }

    // 6. Cryptographic verification of the selective-disclosure presentation.
    const vpRes = await verifyVp(env.vp);
    if (!vpRes.isValid) reasons.push(`presentation invalid: ${vpRes.message}`);

    // 7. Required claims present and satisfy policy predicates.
    for (const c of this.policy.requiredClaims) {
      if (!(c in disclosed)) reasons.push(`required claim '${c}' not disclosed`);
    }
    reasons.push(...this.policy.check(disclosed));

    // 8. Privacy guard: PII must not have been disclosed.
    for (const f of this.policy.forbiddenClaims ?? []) {
      if (f in disclosed) reasons.push(`forbidden claim '${f}' was disclosed`);
    }

    const approved = reasons.length === 0;
    if (approved && ch) ch.used = true; // consume the challenge only on success
    return {
      approved,
      reasons,
      disclosed,
      orderId: approved ? `ORD-${randomBytes(6).toString("hex")}` : undefined,
    };
  }
}
