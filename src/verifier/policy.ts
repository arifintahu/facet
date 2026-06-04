/** A verifier policy: which claims must be disclosed, and the predicate each
 *  disclosed claim must satisfy for the action to be authorized. */
export interface Policy {
  verifierId: string;
  purpose: string;
  /** Claims the presentation must disclose. */
  requiredClaims: string[];
  /** Return a list of human-readable failures (empty = pass). */
  check: (disclosed: Record<string, unknown>) => string[];
  /** Claims that must NOT be disclosed (privacy guard). */
  forbiddenClaims?: string[];
}

/** Mock age- and KYC-gated marketplace. Approves a purchase iff the holder is
 *  proven over 18 and KYC-passed — without learning birthdate, name, or ID. */
export const marketplacePolicy: Policy = {
  verifierId: "t3-marketplace",
  purpose: "age-restricted-purchase",
  requiredClaims: ["ageOver18", "kycStatus"],
  forbiddenClaims: ["birthDate", "documentNumber", "givenName", "familyName"],
  check: (disclosed) => {
    const failures: string[] = [];
    if (disclosed.ageOver18 !== true) failures.push("ageOver18 must be true");
    if (disclosed.kycStatus !== "passed") failures.push("kycStatus must be 'passed'");
    return failures;
  },
};
