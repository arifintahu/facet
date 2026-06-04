/**
 * Phase 1 spike — TRUE selective disclosure verified by T3's own verifyPresentation.
 *
 * Strategy (from reading the SDK source):
 *  - Issue a NON-w3c BBS credential (w3cBbs=false): proof.type 'BbsPlusSignature2020',
 *    proofValue = blsSign signature over getMessages(payload, mandatoryPointers).
 *  - HOLDER DERIVE (not exported by the SDK; we compose it):
 *      blsCreateProof({ signature, publicKey, messages: fullMessages, nonce:'nonce', revealed })
 *    revealing only chosen leaves; ship a PartialCredential with concealed fields removed.
 *  - VERIFY with @terminal3/verify_vp verifyPresentation -> routes to the
 *    'BbsPlusSignature2020Proof' branch, recomputes messages from the partial payload.
 */
import * as bbs from "@terminal3/bbs_vc";
import * as core from "@terminal3/vc_core";
import { verifyPresentation } from "@terminal3/verify_vp";
import { blsCreateProof } from "@mattrglobal/bbs-signatures";

const line = (s: string) => console.log(`\n================ ${s} ================`);

const issuer = new bbs.BbsDID(core.randomKeyBls());
const holder = bbs.bbsDidFromPublicKey(bbs.blsG2PublicKeyFromPrivateKey(core.randomKeyBls()));

const claims = {
  ageOver18: true,
  kycStatus: "passed",
  kycLevel: "tier2",
  birthDate: "1990-01-01",
  documentNumber: "X1234567",
  givenName: "Ada",
  familyName: "Lovelace",
};

// Conceal PII; reveal only the predicates (+ subject id, which is the holder's own DID).
const CONCEAL = new Set(
  ["birthDate", "documentNumber", "givenName", "familyName", "kycLevel"].map(
    (k) => `/credentialSubject/${k}`,
  ),
);

line("ISSUE (non-w3c BBS)");
const vc = await bbs.createBbsCredential(
  issuer, holder, claims, ["T3VerifiedIdentity"],
  undefined, undefined, undefined, undefined, false, // w3cBbs = false
);
const mandatoryPointers: string[] = (vc.proof as any).mandatoryPointers;
console.log("proof.type       :", vc.proof.type);
console.log("mandatoryPointers:", JSON.stringify(mandatoryPointers));

line("DERIVE (selective disclosure)");
const { proof, ...payload } = vc as any;
const fullMsgs: string[] = bbs.getMessages(payload, mandatoryPointers);
const msgBytes = fullMsgs.map((m) => Uint8Array.from(Buffer.from(m, "utf-8")));

// revealed = [0 (mandatory hash)] + every [schema,value] pair whose schema is NOT concealed
const revealed: number[] = [0];
for (let i = 1; i < fullMsgs.length; i += 2) {
  if (!CONCEAL.has(fullMsgs[i]!)) revealed.push(i, i + 1);
}
console.log("total messages   :", fullMsgs.length, "| revealed idx:", JSON.stringify(revealed));

const derived = await blsCreateProof({
  signature: Uint8Array.from(Buffer.from(proof.proofValue, "hex")),
  publicKey: Uint8Array.from(Buffer.from(issuer.signingKey.publicKey, "hex")),
  messages: msgBytes,
  nonce: Uint8Array.from(Buffer.from("nonce", "utf8")),
  revealed,
});

// Build the PartialCredential: clone, drop concealed credentialSubject fields, swap proof.
const partial: any = JSON.parse(JSON.stringify(payload));
for (const k of ["birthDate", "documentNumber", "givenName", "familyName", "kycLevel"]) {
  delete partial.credentialSubject[k];
}
partial.proof = {
  type: "BbsPlusSignature2020Proof",
  proofPurpose: proof.proofPurpose ?? "assertionMethod",
  verificationMethod: proof.verificationMethod,
  created: proof.created,
  mandatoryPointers,
  proofValue: Buffer.from(derived).toString("hex"),
};
console.log("disclosed subject:", JSON.stringify(partial.credentialSubject));
console.log("PII present?     :", "birthDate" in partial.credentialSubject, "/", "documentNumber" in partial.credentialSubject);

line("VERIFY (T3 verifyPresentation)");
const vp = { holder: holder.did, credentials: [partial] };
const ok = await verifyPresentation(vp as any);
console.log("verifyPresentation:", JSON.stringify(ok));

line("NEGATIVE — tamper a revealed claim");
const tampered = JSON.parse(JSON.stringify(partial));
tampered.credentialSubject.ageOver18 = false;
const bad = await verifyPresentation({ holder: holder.did, credentials: [tampered] } as any);
console.log("tampered result  :", JSON.stringify(bad), "(expect isValid:false)");

line("RESULT");
console.log(
  ok.isValid && !bad.isValid
    ? "✅ SELECTIVE DISCLOSURE PROVEN: revealed predicates verify; PII absent; tamper rejected."
    : "❌ Something is off — inspect above.",
);
