import { ethers } from "ethers";
import type { DataToken, DataTokenPayload } from "../types";
import { canonicalizeDataToken, addressFromDid } from "../protocol";

/** User signs (EIP-191) the canonical Data Token payload, granting an agent a capability. */
export async function signDataToken(
  payload: DataTokenPayload,
  userPrivateKey: string,
): Promise<DataToken> {
  const wallet = new ethers.Wallet(userPrivateKey);
  const signature = await wallet.signMessage(canonicalizeDataToken(payload));
  return { payload, signature };
}

/** Verify that a Data Token was signed by the user named in `payload.iss`. */
export function verifyDataTokenSig(token: DataToken): { ok: boolean; signer?: string } {
  try {
    const signer = ethers.verifyMessage(canonicalizeDataToken(token.payload), token.signature);
    const expected = addressFromDid(token.payload.iss);
    return { ok: Boolean(expected) && signer.toLowerCase() === expected!.toLowerCase(), signer };
  } catch {
    return { ok: false };
  }
}
