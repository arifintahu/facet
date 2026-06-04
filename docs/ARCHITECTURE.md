# Architecture

## Modules

```
src/
  config.ts            env (T3_API_KEY as agent key material + hosted base URL)
  types.ts             shared shapes: IdentityAttributes, DataToken, AuditEntry, PresentationEnvelope
  protocol.ts          stableStringify, Data-Token canonicalization, session-message binding
  store.ts             JSON persistence under data/
  world.ts             wires Issuer + User + Agent + Credential + Passport + Verifier
  t3/
    identity.ts        secp256k1 (ethers) + BLS (BbsDID) identities; hosted /v1/did probe
    issuer.ts          createBbsCredential — mock KYC/government issuer (BbsPlusSignature2020)
    holder.ts          derivePresentation — the selective-disclosure derive (composed)
    verifier-core.ts   verifyPresentation wrapper + disclosed-subject helpers
    revocation.ts      authorization-layer revocation registry
  agent/
    data-token.ts      sign/verify user-signed Data Tokens (EIP-191)
    audit.ts           hash-chained, PII-free audit log
    passport.ts        the agent: holds the credential + Data Tokens; prepares presentations
    tools.ts           MCP tool definitions (zod-validated)
    mcp-server.ts      stdio MCP entrypoint
  verifier/
    policy.ts          marketplace policy (required + forbidden claims)
    verifier.ts        challenge issuance + the 8-step evaluate()
    server.ts          HTTP wrapper (/challenge, /verify, /revoke, /policy, /health)
  cli/
    index.ts           commander CLI (setup/grant/buy/revoke/audit/demo)
```

## Actors & keys

| Actor | Key type | DID | Role |
| --- | --- | --- | --- |
| **Issuer** | BLS12-381 (`BbsDID`) | `did:key` | Signs the BBS+ identity credential |
| **User** | secp256k1 (`ethers`, the T3 sandbox token) | `did:ethr` | Holds the credential + PII; signs Data Tokens |
| **Agent** | secp256k1 (`ethers`) | `did:ethr` | Holds Data Tokens; derives & presents proofs |
| **Verifier** | — | — | Issues challenges; decides authorization |

## The credential & selective disclosure

The issuer signs a `BbsPlusSignature2020` credential over `getMessages(payload, mandatoryPointers)`:

```
messages = [ sha256(mandatory fields) , schema_1, value_1, schema_2, value_2, … ]
             ^index 0 (always revealed)   each non-mandatory leaf → a (schema,value) pair, sorted by JSON path
```

`derivePresentation(vc, revealKeys)` (in `t3/holder.ts`):

1. Recompute the full ordered message array with `getMessages`.
2. Reveal index `0` plus the `(schema, value)` pair of each requested leaf (always including `credentialSubject.id`).
3. `blsCreateProof({ signature, publicKey, messages, nonce: "nonce", revealed })` → a BBS proof.
4. Emit a `PartialCredential`: the credential with concealed fields removed and `proof.type = "BbsPlusSignature2020Proof"`.

`verifyPresentation` then recomputes messages from the *partial* payload and runs `blsVerifyProof` — so concealed fields are cryptographically absent, and any change to a revealed value fails verification.

> The public SDK exports no holder-derive; this composition (SDK `getMessages` + mattr `blsCreateProof`) is the project's bridge. Proven in `scripts/spike-derive.ts`.

## Data Token (our implementation of T3N's concept)

A user-signed, non-transferable authorization. Off-chain JWT-style: canonical JSON signed with EIP-191.

```jsonc
{
  "payload": {
    "v": 1, "jti": "<uuid>",
    "iss": "did:ethr:<user>",        // granting user
    "aud": "did:ethr:<agent>",       // grantee agent
    "scope": { "reveal": ["ageOver18","kycStatus"], "verifier": "t3-marketplace", "purpose": "age-restricted-purchase" },
    "iat": 1780616040, "exp": 1780619640, "usageLimit": 5
  },
  "signature": "0x…"                 // ethers personal_sign over stableStringify(payload)
}
```

`scope.reveal` is the **upper bound** of what the agent may disclose; the agent reveals only the verifier's *required* subset (data minimization).

## Request protocol (the `PresentationEnvelope`)

```
Verifier.createChallenge() ──▶ { challenge, verifierId, requiredClaims, purpose }

Agent.preparePresentation():
   pick an active in-scope Data Token (else refuse)
   vp        = buildPresentation(userDid, [ derive(credential, requiredClaims) ])
   agentSig  = sign( "t3-passport-session|" + challenge + "|" + sha256(stableStringify(vp)) )  with the AGENT key
   envelope  = { item, verifierId, challenge, vp, dataToken, agentDid, agentSig }

Verifier.evaluate(envelope):  // every check independent of the agent
   1 challenge known, unused, unexpired           5 token exp / revocation / verifier+purpose scope
   2 Data Token signature valid (by iss)          6 verifyPresentation(vp).isValid
   3 token.aud == agentDid                         7 required claims present + policy predicates
   4 agentSig recovers to agentDid                 8 forbidden (PII) claims absent
   ⇒ approve only if zero reasons; consume the challenge
```

The agent signature over the challenge + VP digest gives **replay resistance** and **proof-of-possession** that the hardcoded BBS nonce cannot.

## Persistence

`world.ts` serializes identities, the credential, issued Data Tokens (with remaining uses), and revocations to `data/state.json` (gitignored). The MCP server and CLI share this world, so a `request_purchase` in Claude and a `buy` on the CLI operate on the same agent.

## Why these boundaries

- `t3/*` isolates everything that touches the Terminal 3 SDK, so the rest of the system depends on small typed wrappers, not SDK internals.
- The verifier never trusts the agent: it re-derives messages, re-checks signatures, and re-applies policy. Compromising the agent cannot forge an approval.
- Audit detail carries claim **names** only; `test/agent-flow.test.ts` asserts no PII value appears in the serialized log.
