import {
  userIdentity,
  newKeyIdentity,
  keyIdentityFrom,
  newIssuerIdentity,
  issuerIdentityFrom,
  type KeyIdentity,
  type IssuerIdentity,
} from "./t3/identity";
import { issueIdentityCredential } from "./t3/issuer";
import { Passport } from "./agent/passport";
import { Verifier } from "./verifier/verifier";
import { marketplacePolicy } from "./verifier/policy";
import { RevocationRegistry } from "./t3/revocation";
import { readJsonFile, writeJsonFile, fileExists } from "./store";
import type { IdentityAttributes, SignedCredential, DataToken } from "./types";

const STATE_FILE = "state.json";

/** Demo persona — over 18 & 21, KYC-passed, with PII that is never disclosed. */
export const DEFAULT_ATTRS: IdentityAttributes = {
  ageOver18: true,
  ageOver21: true,
  kycStatus: "passed",
  kycLevel: "tier2",
  birthDate: "1991-07-02",
  documentNumber: "P1234567",
  givenName: "Ada",
  familyName: "Lovelace",
  nationality: "GB",
  residenceCountry: "GB",
};

interface PersistedState {
  version: 1;
  user: { privateKey: string; fromSandbox: boolean };
  agent: { privateKey: string };
  issuer: { privateKey: string };
  credential: SignedCredential;
  tokens: Array<{ token: DataToken; usesLeft: number }>;
  revoked: Record<string, { at: string; reason?: string }>;
}

export interface World {
  user: KeyIdentity & { fromSandbox: boolean };
  agent: KeyIdentity;
  issuer: IssuerIdentity;
  credential: SignedCredential;
  revocation: RevocationRegistry;
  passport: Passport;
  verifier: Verifier;
  created: boolean;
}

export function worldExists(): boolean {
  return fileExists(STATE_FILE);
}

/** Load the persisted demo world, or create and persist a fresh one. */
export async function loadOrCreateWorld(attrs: IdentityAttributes = DEFAULT_ATTRS): Promise<World> {
  const state = readJsonFile<PersistedState>(STATE_FILE);
  if (state) {
    const user = { ...keyIdentityFrom(state.user.privateKey), fromSandbox: state.user.fromSandbox };
    const agent = keyIdentityFrom(state.agent.privateKey);
    const issuer = issuerIdentityFrom(state.issuer.privateKey);
    const revocation = RevocationRegistry.fromJSON(state.revoked);
    const passport = new Passport({
      user,
      agent,
      credential: state.credential,
      revocation,
      tokens: state.tokens,
    });
    const verifier = new Verifier(marketplacePolicy, revocation);
    return { user, agent, issuer, credential: state.credential, revocation, passport, verifier, created: false };
  }

  const world = await createWorld(attrs);
  saveWorld(world);
  return world;
}

/** Build a fresh world in memory (no disk I/O). Used by the deterministic demo. */
export async function createWorld(attrs: IdentityAttributes = DEFAULT_ATTRS): Promise<World> {
  const u = userIdentity();
  const user = { ...keyIdentityFrom(u.privateKey), fromSandbox: u.fromSandbox };
  const agent = newKeyIdentity();
  const issuer = newIssuerIdentity();
  const credential = await issueIdentityCredential(issuer, user.did, attrs);
  const revocation = new RevocationRegistry();
  const passport = new Passport({ user, agent, credential, revocation });
  const verifier = new Verifier(marketplacePolicy, revocation);
  return { user, agent, issuer, credential, revocation, passport, verifier, created: true };
}

/** Persist the mutable parts of the world (tokens, revocation) plus identities. */
export function saveWorld(world: World): void {
  const state: PersistedState = {
    version: 1,
    user: { privateKey: world.user.privateKey, fromSandbox: world.user.fromSandbox },
    agent: { privateKey: world.agent.privateKey },
    issuer: { privateKey: world.issuer.privateKey },
    credential: world.credential,
    tokens: world.passport.exportTokens(),
    revoked: world.revocation.toJSON(),
  };
  writeJsonFile(STATE_FILE, state);
}
