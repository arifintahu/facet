import * as bbs from "@terminal3/bbs_vc";
import * as core from "@terminal3/vc_core";
import { blsCreateProof } from "@mattrglobal/bbs-signatures";
import type { SignedCredential, PartialCredential, VerifiablePresentation } from "../types";

/**
 * Holder-side selective disclosure.
 *
 * The public SDK exports issuance and verification but NOT a holder "derive"
 * (see docs/BUGS.md #16). We compose it from the SDK's `getMessages` plus
 * `@mattrglobal/bbs-signatures` `blsCreateProof`, producing a `PartialCredential`
 * that T3N's own `verifyPresentation` accepts. Proven in scripts/spike-derive.ts.
 */

// The SDK hardcodes this BBS presentation nonce in verifyPresentation (BUGS.md #17).
const BBS_NONCE = Uint8Array.from(Buffer.from("nonce", "utf8"));

// The subject id (the holder's own DID) is always revealed as the binding anchor.
const ALWAYS_REVEAL = new Set<string>(["/credentialSubject/id"]);

export interface DerivedDisclosure {
  partial: PartialCredential;
  revealed: string[]; // claim names disclosed (excluding id)
  concealed: string[]; // claim names withheld
}

function toPointer(key: string): string {
  return key.startsWith("/") ? key : `/credentialSubject/${key}`;
}

/**
 * Derive a presentation that reveals only `revealKeys` (plus the subject id),
 * concealing every other credentialSubject field while keeping the proof valid.
 */
export async function derivePresentation(
  vc: SignedCredential,
  revealKeys: string[],
): Promise<DerivedDisclosure> {
  const proof = vc.proof as unknown as {
    type?: string;
    proofValue: string;
    proofPurpose?: string;
    verificationMethod?: string;
    created?: string;
    mandatoryPointers: string[];
  };
  if (proof?.type !== "BbsPlusSignature2020") {
    throw new Error(
      `derivePresentation expects a 'BbsPlusSignature2020' credential; got '${proof?.type}'. Issue with w3cBbs=false.`,
    );
  }

  const { proof: _omit, ...payload } = vc as unknown as {
    proof: unknown;
    issuer: string;
    credentialSubject: Record<string, unknown>;
  } & Record<string, unknown>;

  const mandatoryPointers = proof.mandatoryPointers;
  const fullMsgs = bbs.getMessages(payload, mandatoryPointers);
  const msgBytes = fullMsgs.map((m) => Uint8Array.from(Buffer.from(m, "utf-8")));

  const revealPointers = new Set<string>([...ALWAYS_REVEAL, ...revealKeys.map(toPointer)]);

  // Messages layout: [mandatoryHash, schema_1, value_1, schema_2, value_2, ...].
  // Always reveal index 0; reveal a [schema,value] pair iff its schema is requested.
  const revealedIdx: number[] = [0];
  for (let i = 1; i < fullMsgs.length; i += 2) {
    const schema = fullMsgs[i];
    if (schema !== undefined && revealPointers.has(schema)) {
      revealedIdx.push(i, i + 1);
    }
  }

  const derived = await blsCreateProof({
    signature: Uint8Array.from(Buffer.from(proof.proofValue, "hex")),
    publicKey: Uint8Array.from(Buffer.from(core.getPublicKeyFromDidKey(payload.issuer), "hex")),
    messages: msgBytes,
    nonce: BBS_NONCE,
    revealed: revealedIdx,
  });

  const disclosedSubject: Record<string, unknown> = {};
  const revealed: string[] = [];
  const concealed: string[] = [];
  for (const [k, val] of Object.entries(payload.credentialSubject)) {
    if (k === "id" || revealPointers.has(`/credentialSubject/${k}`)) {
      disclosedSubject[k] = val;
      if (k !== "id") revealed.push(k);
    } else {
      concealed.push(k);
    }
  }

  const partial = {
    ...structuredClone(payload),
    credentialSubject: disclosedSubject,
    proof: {
      type: "BbsPlusSignature2020Proof",
      proofPurpose: proof.proofPurpose ?? "assertionMethod",
      verificationMethod: proof.verificationMethod,
      created: proof.created,
      mandatoryPointers,
      proofValue: Buffer.from(derived).toString("hex"),
    },
  } as unknown as PartialCredential;

  return { partial, revealed, concealed };
}

export function buildPresentation(
  holderDid: string,
  credentials: PartialCredential[],
): VerifiablePresentation {
  return { holder: holderDid, credentials };
}
