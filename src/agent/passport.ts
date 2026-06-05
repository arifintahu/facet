import { randomUUID } from "node:crypto";
import { ethers } from "ethers";
import type { KeyIdentity } from "../t3/identity";
import type {
  SignedCredential,
  DataToken,
  DataTokenPayload,
  PresentationEnvelope,
} from "../types";
import { derivePresentation, buildPresentation } from "../t3/holder";
import { signDataToken } from "./data-token";
import { AuditLog } from "./audit";
import { RevocationRegistry } from "../t3/revocation";
import { sessionMessage } from "../protocol";

const nowSec = (): number => Math.floor(Date.now() / 1000);

export interface GrantOptions {
  reveal: string[]; // upper bound of claims the agent may disclose under this grant
  verifier: string; // verifier id this grant applies to ("*" = any)
  purpose: string;
  ttlSeconds?: number;
  usageLimit?: number;
}

export interface DataTokenStatus {
  jti: string;
  scope: DataTokenPayload["scope"];
  iat: number;
  exp: number;
  usesLeft: number;
  status: "active" | "expired" | "revoked" | "exhausted";
}

/**
 * Facet — the agent's passport: an agent identity plus a held credential, a set
 * of user-signed Data Tokens bounding what it may disclose, and a tamper-evident
 * audit log. The agent never holds the user's signing authority — each grant is
 * a separate, revocable, time-boxed, usage-limited Data Token signed by the user.
 */
export class Passport {
  readonly user: KeyIdentity;
  readonly agent: KeyIdentity;
  readonly audit = new AuditLog();
  private readonly credential: SignedCredential;
  private readonly revocation: RevocationRegistry;
  private readonly tokens = new Map<string, { token: DataToken; usesLeft: number }>();

  constructor(args: {
    user: KeyIdentity;
    agent: KeyIdentity;
    credential: SignedCredential;
    revocation?: RevocationRegistry;
    tokens?: Array<{ token: DataToken; usesLeft: number }>;
  }) {
    this.user = args.user;
    this.agent = args.agent;
    this.credential = args.credential;
    this.revocation = args.revocation ?? new RevocationRegistry();
    for (const rec of args.tokens ?? []) {
      this.tokens.set(rec.token.payload.jti, { token: rec.token, usesLeft: rec.usesLeft });
    }
  }

  /** Serializable view of issued Data Tokens (for persistence). */
  exportTokens(): Array<{ token: DataToken; usesLeft: number }> {
    return [...this.tokens.values()].map((r) => ({ token: r.token, usesLeft: r.usesLeft }));
  }

  get revocationRegistry(): RevocationRegistry {
    return this.revocation;
  }

  /** User issues (signs) a Data Token granting the agent a bounded capability. */
  async issueDataToken(opts: GrantOptions): Promise<DataToken> {
    const iat = nowSec();
    const payload: DataTokenPayload = {
      v: 1,
      jti: randomUUID(),
      iss: this.user.did,
      aud: this.agent.did,
      scope: { reveal: [...opts.reveal], verifier: opts.verifier, purpose: opts.purpose },
      iat,
      exp: iat + (opts.ttlSeconds ?? 3600),
      usageLimit: opts.usageLimit ?? 5,
    };
    const token = await signDataToken(payload, this.user.privateKey);
    this.tokens.set(payload.jti, { token, usesLeft: payload.usageLimit });
    this.audit.append(this.agent.did, "grant_issued", {
      jti: payload.jti,
      reveal: payload.scope.reveal,
      verifier: payload.scope.verifier,
      purpose: payload.scope.purpose,
      exp: payload.exp,
      usageLimit: payload.usageLimit,
    });
    return token;
  }

  listDataTokens(): DataTokenStatus[] {
    return [...this.tokens.values()].map(({ token, usesLeft }) => {
      const p = token.payload;
      let status: DataTokenStatus["status"] = "active";
      if (this.revocation.isRevoked(p.jti)) status = "revoked";
      else if (p.exp < nowSec()) status = "expired";
      else if (usesLeft <= 0) status = "exhausted";
      return { jti: p.jti, scope: p.scope, iat: p.iat, exp: p.exp, usesLeft, status };
    });
  }

  revokeDataToken(jti: string, reason?: string): void {
    this.revocation.revoke(jti, reason);
    this.audit.append(this.agent.did, "grant_revoked", { jti, reason: reason ?? null });
  }

  /** User revokes every active Data Token at once — instantly cuts off the agent. */
  revokeAllDataTokens(reason = "revoke-all"): string[] {
    const revoked: string[] = [];
    for (const { token } of this.tokens.values()) {
      const jti = token.payload.jti;
      if (!this.revocation.isRevoked(jti)) {
        this.revocation.revoke(jti, reason);
        revoked.push(jti);
      }
    }
    if (revoked.length > 0) {
      this.audit.append(this.agent.did, "grants_revoked_all", { count: revoked.length, jtis: revoked });
    }
    return revoked;
  }

  /**
   * Prepare a presentation for a verifier challenge using an eligible Data Token,
   * disclosing only the required claims (minimal disclosure). Throws if no active,
   * in-scope, unexpired, unrevoked token covers the required claims.
   */
  async preparePresentation(args: {
    item: string;
    verifierId: string;
    challenge: string;
    requiredClaims: string[];
  }): Promise<PresentationEnvelope> {
    const rec = this.selectToken(args.verifierId, args.requiredClaims);
    if (!rec) {
      this.audit.append(this.agent.did, "presentation_denied", {
        verifier: args.verifierId,
        requiredClaims: args.requiredClaims,
        reason: "no active in-scope Data Token",
      });
      throw new Error("No active Data Token authorizes this disclosure");
    }

    // Minimal disclosure: reveal only what the verifier requires (⊆ token scope).
    const { partial, revealed, concealed } = await derivePresentation(
      this.credential,
      args.requiredClaims,
    );
    const vp = buildPresentation(this.user.did, [partial]);

    const agentWallet = new ethers.Wallet(this.agent.privateKey);
    const agentSig = await agentWallet.signMessage(sessionMessage(args.challenge, vp));

    rec.usesLeft -= 1;
    this.audit.append(this.agent.did, "presentation", {
      jti: rec.token.payload.jti,
      verifier: args.verifierId,
      item: args.item,
      revealed,
      concealed,
      challenge: args.challenge,
    });

    return {
      item: args.item,
      verifierId: args.verifierId,
      challenge: args.challenge,
      vp,
      dataToken: rec.token,
      agentDid: this.agent.did,
      agentSig,
    };
  }

  private selectToken(
    verifierId: string,
    requiredClaims: string[],
  ): { token: DataToken; usesLeft: number } | undefined {
    for (const rec of this.tokens.values()) {
      const p = rec.token.payload;
      if (this.revocation.isRevoked(p.jti)) continue;
      if (rec.usesLeft <= 0) continue;
      if (p.exp < nowSec()) continue;
      if (p.scope.verifier !== "*" && p.scope.verifier !== verifierId) continue;
      if (!requiredClaims.every((c) => p.scope.reveal.includes(c))) continue;
      return rec;
    }
    return undefined;
  }
}
