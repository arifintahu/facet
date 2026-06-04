import { ethers } from "ethers";
import * as bbs from "@terminal3/bbs_vc";
import * as core from "@terminal3/vc_core";
import { config } from "../config";

/**
 * Identity helpers.
 *
 * - Users & agents are keyed with secp256k1 (ethers) — the user's key is the
 *   Terminal 3 sandbox token, which doubles as their Data-Token signing key.
 * - Issuers are keyed with BLS12-381 (BbsDID) for BBS+ credential signing.
 */

export interface KeyIdentity {
  did: string;
  address: string;
  privateKey: string;
}

export interface IssuerIdentity {
  did: string;
  privateKey: string;
  publicKey: string;
  bbsDid: bbs.BbsDID;
}

const SECP256K1_HEX = /^0x[0-9a-fA-F]{64}$/;

/** Build a secp256k1 identity from a raw private key (0x-prefixed, 32 bytes). */
export function keyIdentityFrom(privateKey: string): KeyIdentity {
  const wallet = new ethers.Wallet(privateKey);
  return {
    did: `did:ethr:${wallet.address}`,
    address: wallet.address,
    privateKey: wallet.privateKey,
  };
}

/** A fresh random secp256k1 identity (used for agents). */
export function newKeyIdentity(): KeyIdentity {
  return keyIdentityFrom(ethers.Wallet.createRandom().privateKey);
}

/**
 * The user (data owner) identity, seeded from the T3 sandbox token when it is a
 * valid secp256k1 key. Falls back to a random key so the demo always runs.
 */
export function userIdentity(): KeyIdentity & { fromSandbox: boolean } {
  const key = config.T3_API_KEY;
  if (key && SECP256K1_HEX.test(key)) {
    return { ...keyIdentityFrom(key), fromSandbox: true };
  }
  return { ...newKeyIdentity(), fromSandbox: false };
}

/** A fresh BLS issuer identity (mock KYC / government authority). */
export function newIssuerIdentity(): IssuerIdentity {
  const privateKey = core.randomKeyBls();
  const bbsDid = new bbs.BbsDID(privateKey);
  return {
    did: bbsDid.did,
    privateKey,
    publicKey: bbsDid.signingKey.publicKey,
    bbsDid,
  };
}

/** Reconstruct a BLS issuer identity from a stored private key. */
export function issuerIdentityFrom(privateKey: string): IssuerIdentity {
  const bbsDid = new bbs.BbsDID(privateKey);
  return { did: bbsDid.did, privateKey, publicKey: bbsDid.signingKey.publicKey, bbsDid };
}

/** Parse a "did:method:identifier" string into the SDK's DID object. */
export function didFromString(did: string): core.DID {
  const parts = did.split(":");
  if (parts.length < 3 || parts[0] !== "did") {
    throw new Error(`Invalid DID string: ${did}`);
  }
  const method = parts[1]!;
  const identifier = parts.slice(2).join(":");
  return new core.DID(method, identifier);
}

/**
 * Best-effort probe of the hosted T3 API for the agent's network DID.
 * Returns the status so the caller can surface (and we can log) the current
 * 401 / maintenance behaviour without the demo depending on it.
 */
export async function fetchHostedAgentDid(): Promise<{
  ok: boolean;
  did?: string;
  status?: number;
  error?: string;
}> {
  if (!config.T3_API_KEY) return { ok: false, error: "no T3_API_KEY configured" };
  try {
    const res = await fetch(`${config.T3_BASE_URL}/v1/did`, {
      headers: { "x-api-token": config.T3_API_KEY, accept: "application/json" },
    });
    if (!res.ok) return { ok: false, status: res.status };
    const data = (await res.json()) as { data?: { did?: string } };
    return { ok: true, did: data?.data?.did, status: res.status };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}
