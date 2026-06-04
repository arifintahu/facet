/**
 * Phase 1 crypto spike. Throwaway. Goals:
 *  1. Confirm @terminal3/* import cleanly (done) and the issue->verify happy path runs.
 *  2. Exercise BOTH the default BBS proof and the W3C bbs-2023 proof variants.
 *  3. Establish key generation via randomKeyBls() and real did:key holders.
 */
import * as bbs from "@terminal3/bbs_vc";
import * as core from "@terminal3/vc_core";

const tag = (s: string) => `\n================ ${s} ================`;

console.log(tag("KEY GEN"));
const issuerPriv: string = core.randomKeyBls();
console.log("randomKeyBls ->", issuerPriv.slice(0, 12) + "…", "len", issuerPriv.length);

const issuer = new bbs.BbsDID(issuerPriv);
console.log("issuer.did       :", issuer.did);
console.log("issuer.pubKey    :", issuer.signingKey.publicKey.slice(0, 24) + "…");

const holderPriv: string = core.randomKeyBls();
const holderPub: string = bbs.blsG2PublicKeyFromPrivateKey(holderPriv);
const holder = bbs.bbsDidFromPublicKey(holderPub);
console.log("holder.did       :", holder.did);

const claims = {
  ageOver18: true,
  kycStatus: "passed",
  kycLevel: "tier2",
  birthDate: "1990-01-01",
  documentNumber: "X1234567",
  givenName: "Ada",
  familyName: "Lovelace",
};

console.log(tag("ISSUE + VERIFY — default BBS proof"));
try {
  const vc = await bbs.createBbsCredential(issuer, holder, claims, ["T3VerifiedIdentity"]);
  console.log("VC keys          :", Object.keys(vc).join(", "));
  console.log("proof.type       :", vc.proof?.type, "| cryptosuite:", (vc.proof as any)?.cryptosuite);
  console.log("proof.proofValue :", String(vc.proof?.proofValue).slice(0, 40) + "…");
  console.log("mandatoryPointers:", JSON.stringify((vc.proof as any)?.mandatoryPointers));
  const res = await bbs.verifyBbsVc(vc);
  console.log("verifyBbsVc      :", JSON.stringify(res));
} catch (e) {
  console.error("DEFAULT ERROR:", (e as Error).stack ?? (e as Error).message);
}

console.log(tag("ISSUE + VERIFY — W3C bbs-2023 proof"));
try {
  const vcW3c = await bbs.createBbsCredential(
    issuer,
    holder,
    claims,
    ["T3VerifiedIdentity"],
    undefined,
    undefined,
    undefined,
    bbs.makeBBSPlusW3cProof,
    true,
  );
  console.log("proof.type       :", vcW3c.proof?.type, "| cryptosuite:", (vcW3c.proof as any)?.cryptosuite);
  console.log("proof.proofValue :", String(vcW3c.proof?.proofValue).slice(0, 40) + "…");
  console.log("mandatoryPointers:", JSON.stringify((vcW3c.proof as any)?.mandatoryPointers));
  const resHolder = await bbs.verifyBbsVCW3c(vcW3c);
  console.log("verifyBbsVCW3c   :", JSON.stringify(resHolder));

  // Save for the derive experiment in a follow-up spike.
  const fs = await import("node:fs");
  fs.writeFileSync(
    "scripts/.spike-w3c-vc.json",
    JSON.stringify({ vc: vcW3c, issuerPriv, holderPriv, issuerDid: issuer.did, holderDid: holder.did }, null, 2),
  );
  console.log("saved W3C VC -> scripts/.spike-w3c-vc.json");
} catch (e) {
  console.error("W3C ERROR:", (e as Error).stack ?? (e as Error).message);
}
