import * as bbs from "@terminal3/bbs_vc";
import type { SignedCredential, IdentityAttributes } from "../types";
import { didFromString, type IssuerIdentity } from "./identity";

/**
 * Mock KYC / government issuer. Issues a "T3 Verified Identity" BBS+ credential
 * to a subject. Uses the non-w3c `BbsPlusSignature2020` format, which supports
 * holder-side selective disclosure verified by `verifyPresentation`
 * (proven in the Phase 1 spike).
 */
export async function issueIdentityCredential(
  issuer: IssuerIdentity,
  subjectDid: string,
  attributes: IdentityAttributes,
  opts: { validFrom?: Date; validUntil?: Date } = {},
): Promise<SignedCredential> {
  const subject = didFromString(subjectDid);
  return bbs.createBbsCredential(
    issuer.bbsDid,
    subject,
    attributes as unknown as Record<string, unknown>,
    ["T3VerifiedIdentity"],
    opts.validFrom,
    opts.validUntil,
    undefined, // no revocation options (no chain in sandbox)
    undefined, // default proof function
    false, // w3cBbs = false
  );
}
