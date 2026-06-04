import { createHash } from "node:crypto";
import type { DataTokenPayload, VerifiablePresentation } from "./types";

/** Deterministic JSON (sorted keys) so two parties sign/hash identical bytes. */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(",")}}`;
}

/** Canonical bytes a user signs to mint a Data Token. */
export function canonicalizeDataToken(payload: DataTokenPayload): string {
  return stableStringify(payload);
}

/** Extract the 0x address from a did:ethr / did:pkh style DID. */
export function addressFromDid(did: string): string | undefined {
  const id = did.split(":").pop();
  return id && /^0x[0-9a-fA-F]{40}$/.test(id) ? id : undefined;
}

/**
 * The message the agent signs to bind its response to a verifier's challenge.
 * Includes a digest of the exact presentation, so the signature covers both
 * "who is responding" (agent key) and "to which challenge + payload".
 */
export function sessionMessage(challenge: string, vp: VerifiablePresentation): string {
  const digest = createHash("sha256").update(stableStringify(vp)).digest("hex");
  return `t3-passport-session|${challenge}|${digest}`;
}
