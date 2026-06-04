import { verifyPresentation } from "@terminal3/verify_vp";
import type { VerifiablePresentation, VerificationResult } from "../types";

/** Cryptographically verify a presentation via Terminal 3's verify_vp SDK. */
export async function verifyVp(vp: VerifiablePresentation): Promise<VerificationResult> {
  return verifyPresentation(vp as Parameters<typeof verifyPresentation>[0]);
}

/** Claims actually disclosed in the (first credential of the) presentation. */
export function disclosedSubjectOf(vp: VerifiablePresentation): Record<string, unknown> {
  const cred = vp.credentials?.[0] as { credentialSubject?: Record<string, unknown> } | undefined;
  return cred?.credentialSubject ?? {};
}

/** Issuer DID asserted by the (first credential of the) presentation. */
export function issuerOf(vp: VerifiablePresentation): string | undefined {
  const cred = vp.credentials?.[0] as { issuer?: string } | undefined;
  return cred?.issuer;
}
