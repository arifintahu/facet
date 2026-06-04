import { describe, it, expect, beforeAll } from "vitest";
import { newIssuerIdentity, userIdentity } from "../src/t3/identity";
import { issueIdentityCredential } from "../src/t3/issuer";
import { derivePresentation, buildPresentation } from "../src/t3/holder";
import { verifyVp, disclosedSubjectOf } from "../src/t3/verifier-core";
import type { IdentityAttributes, SignedCredential } from "../src/types";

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

describe("BBS selective-disclosure loop", () => {
  let vc: SignedCredential;
  let holderDid: string;

  beforeAll(async () => {
    const issuer = newIssuerIdentity();
    const user = userIdentity();
    holderDid = user.did;
    vc = await issueIdentityCredential(issuer, user.did, ATTRS);
  }, 30000);

  it("issues a BbsPlusSignature2020 credential with the subject claims", () => {
    expect((vc.proof as { type?: string }).type).toBe("BbsPlusSignature2020");
    expect((vc.credentialSubject as unknown as Record<string, unknown>).ageOver18).toBe(true);
  });

  it("reveals only requested predicates, conceals PII, and verifies", async () => {
    const { partial, revealed, concealed } = await derivePresentation(vc, ["ageOver18", "kycStatus"]);
    const vp = buildPresentation(holderDid, [partial]);

    const res = await verifyVp(vp);
    expect(res.isValid).toBe(true);

    const disclosed = disclosedSubjectOf(vp);
    expect(disclosed.ageOver18).toBe(true);
    expect(disclosed.kycStatus).toBe("passed");
    // PII must be cryptographically absent.
    expect(disclosed.birthDate).toBeUndefined();
    expect(disclosed.documentNumber).toBeUndefined();
    expect(disclosed.givenName).toBeUndefined();

    expect([...revealed].sort()).toEqual(["ageOver18", "kycStatus"]);
    expect(concealed).toEqual(expect.arrayContaining(["birthDate", "documentNumber", "givenName"]));
  });

  it("rejects a tampered disclosed claim", async () => {
    const { partial } = await derivePresentation(vc, ["ageOver18", "kycStatus"]);
    (partial as unknown as { credentialSubject: Record<string, unknown> }).credentialSubject.ageOver18 = false;
    const res = await verifyVp(buildPresentation(holderDid, [partial]));
    expect(res.isValid).toBe(false);
  });

  it("supports a different disclosure subset", async () => {
    const { partial } = await derivePresentation(vc, ["ageOver21"]);
    const vp = buildPresentation(holderDid, [partial]);
    const disclosed = disclosedSubjectOf(vp);
    expect(disclosed.ageOver21).toBe(true);
    expect(disclosed.ageOver18).toBeUndefined();
    expect(disclosed.kycStatus).toBeUndefined();
    expect((await verifyVp(vp)).isValid).toBe(true);
  });

  it("guards against deriving from a non-BBS credential", async () => {
    const bad = {
      ...vc,
      proof: { ...(vc.proof as object), type: "DataIntegrityProof" },
    } as unknown as SignedCredential;
    await expect(derivePresentation(bad, ["ageOver18"])).rejects.toThrow(/BbsPlusSignature2020/);
  });
});
