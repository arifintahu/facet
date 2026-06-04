import type {
  SignedCredential,
  PartialCredential,
  VerifiablePresentation,
  VerificationResult,
} from "@terminal3/vc_core";

export type {
  SignedCredential,
  PartialCredential,
  VerifiablePresentation,
  VerificationResult,
};

/** Attributes carried by a "T3 Verified Identity" credential.
 *  PII fields are issued but concealed at presentation time. */
export interface IdentityAttributes {
  ageOver18: boolean;
  ageOver21: boolean;
  kycStatus: "passed" | "pending" | "failed";
  kycLevel: string;
  // --- PII (never disclosed for a routine purchase) ---
  birthDate: string;
  documentNumber: string;
  givenName: string;
  familyName: string;
  nationality: string;
  residenceCountry: string;
}

/** Claim-name → JSON pointer under credentialSubject. */
export const SUBJECT_POINTER = (key: string): string => `/credentialSubject/${key}`;

/**
 * A user-signed authorization granting an agent a bounded capability.
 * This is our implementation of T3N's "Data Token": scope + usage limits +
 * validity, non-transferable, off-chain JWT-style (here: EIP-191 signed JSON).
 */
export interface DataTokenPayload {
  v: 1;
  jti: string; // unique id (revocation handle)
  iss: string; // granting user DID
  aud: string; // grantee agent DID
  scope: {
    reveal: string[]; // credentialSubject fields the agent may disclose
    verifier: string; // verifier id this grant applies to ("*" = any)
    purpose: string; // human-readable purpose
  };
  iat: number; // issued-at (unix seconds)
  exp: number; // expiry (unix seconds)
  usageLimit: number; // max presentations permitted (>= 1)
}

export interface DataToken {
  payload: DataTokenPayload;
  /** EIP-191 personal_sign over the canonical JSON of `payload`, by `iss`. */
  signature: string;
}

/** One tamper-evident, PII-free audit-log entry. */
export interface AuditEntry {
  seq: number;
  ts: string; // ISO timestamp
  actor: string; // agent DID
  action: string;
  detail: Record<string, unknown>; // claim NAMES + decisions only — never raw PII
  prevHash: string;
  hash: string;
}

/** Result of a verifier evaluating a presentation against its policy. */
export interface VerificationOutcome {
  approved: boolean;
  reasons: string[];
  disclosed: Record<string, unknown>;
  orderId?: string;
}

/** What the agent sends to a verifier: the selective-disclosure presentation,
 *  the user-signed Data Token authorizing it, and the agent's session signature
 *  binding the response to the verifier's challenge (replay resistance). */
export interface PresentationEnvelope {
  item: string;
  verifierId: string;
  challenge: string;
  vp: VerifiablePresentation;
  dataToken: DataToken;
  agentDid: string;
  agentSig: string;
}
