# Terminal 3 — Onboarding Bugs & Documentation Gaps

Submission for the **$200 Bug Discovery Bounty** (Terminal 3 Agent Dev Kit Bounty, beta).

**Reporter:** miftahul97@gmail.com
**Window tested:** 2026-06-05 (hackathon runs 4–7 Jun 2026, GMT+8)
**Method:** Built a real agent against the public VC SDK + REST API (this repo) and recorded every blocker, broken link, and gap encountered during onboarding.

Severity legend: 🔴 blocker · 🟠 major · 🟡 minor · 🔵 docs/polish

---

## A. Onboarding / API access (found while wiring up the test token)

### 1. 🔴 Claimed test token returns `401` on the documented `GET /v1/did`
- **Where:** `GET https://staging.terminal3.io/v1/did` (and `https://api.terminal3.io/v1/did`), header `X-API-Token: 0x2994…` per [api-reference/t3-api/getting-started](https://docs.terminal3.io/api-reference/t3-api/getting-started).
- **Expected:** `200 { "data": { "did": "…" } }` for a freshly claimed sandbox token.
- **Actual:** `401` for every variant. Crucially, a request **with** the token and a request with **no auth header at all** return the *same* `401` — so the token is not being recognized/provisioned, not merely malformed.
- **Repro:** `curl -i -H "X-API-Token: <claimed-token>" https://staging.terminal3.io/v1/did`
- **Impact:** A developer who claims a token via the hackathon flow cannot make the documented first call. Blocks the entire hosted-API onboarding path.

### 2. 🟠 `401` responses have an empty body (no error detail)
- **Where:** `GET /v1/did` on `staging.terminal3.io`.
- **Expected:** A JSON error explaining the cause (e.g. `{ "error": "invalid_token" }` vs `token_not_provisioned` vs `missing_subclient`).
- **Actual:** Empty body. A developer cannot tell *why* auth failed (bad token? wrong header? not yet active?).
- **Impact:** Hours of guesswork. Contrast with the root `GET /` which returns a clean `{"status":"ok"}`.

### 3. 🟠 Dashboard `network.terminal3.io` is "Under Maintenance" during the hackathon
- **Where:** `https://network.terminal3.io` — the dashboard hosting the "AI Agents" tab used to register an agent DID ([data-owner-guide/delegate-access](https://docs.terminal3.io/t3n/data-owner-guide/delegate-access)).
- **Actual:** Returns HTTP 200 but renders a full-page "Under Maintenance" screen.
- **Impact:** The documented agent-registration / delegation flow ("log into the dashboard → AI Agents tab → create agent") is unavailable for the duration of a time-boxed challenge.

### 4. 🟡 API "Getting Started" omits the base URL and a copy-pasteable example
- **Where:** [api-reference/t3-api/getting-started](https://docs.terminal3.io/api-reference/t3-api/getting-started).
- **Actual:** States the header is `X-API-Token` but lists **no base URL** and **no curl example**; says to email `enterprise@terminal3.io` for a key. The base URL (`staging.terminal3.io`) only appears on individual endpoint pages.
- **Impact:** No single page lets a developer make their first successful call.

### 5. 🟡 No token-claim / sandbox page in the docs
- **Where:** The hackathon repeatedly says "head over to the tokens claim page," but [llms.txt](https://docs.terminal3.io/llms.txt) lists no getting-started, token-claim, or sandbox page. Production vs `staging` base URL is never stated.

---

## B. SDK & packages

### 6. 🟠 Issuer / holder VC SDK is effectively undocumented on the docs site
- **Where:** [api-reference/vc-sdk](https://docs.terminal3.io/api-reference/vc-sdk/getting-started). Only the **verifier** path (`verify-presentation`) has a page. Issuing (`createBbsCredential`), preparing payloads (`prepareCredentialPayload`), and deriving selective-disclosure presentations (`makeBBSPlusW3cProof`) appear **only** in the npm package READMEs, not the hosted docs.
- **Impact:** The headline capability (issue → selectively disclose) has no hosted walkthrough.

### 7. 🟡 `@terminal3/vc_core` README install step is wrong
- **Where:** npm `@terminal3/vc_core` (v0.0.37) README → "To install the SDK, use yarn: `yarn install`".
- **Expected:** `yarn add @terminal3/vc_core` (or the documented multi-package install). `yarn install` installs an existing project's deps; it does not add the package.

### 8. 🟠 `@terminal3/*` packages pull in deprecated / vulnerable transitive deps
- **Where:** `npm install @terminal3/bbs_vc @terminal3/vc_core @terminal3/verify_vc @terminal3/verify_vp @terminal3/revoke_vc`.
- **Actual:** npm reports **17 vulnerabilities (13 moderate, 4 high)** from deprecated transitive packages (`inflight`, old `glob@7`, `tar@6`, `multibase`, `npmlog`, `gauge`, `node-domexception`, `uuid@10`).
- **Impact:** Supply-chain risk inherited by every integrator; several have published advisories.

### 9. 🔵 No concrete MCP or T3N SDK code, and both are email-gated
- **Where:** [developer-guide/developer-overview](https://docs.terminal3.io/t3n/developer-guide/developer-overview). MCP and the T3N SDK are presented as the two recommended integration paths, but neither has sample code, package names, or endpoints — and both require emailing `enterprise@terminal3.io` with no self-serve path.

### 10. 🔵 No Python SDK despite docs implying broader language support
- **Where:** VC SDK is TypeScript/npm only; no Python equivalent, though use-cases imply general backend integration.

---

## C. Broken links (404)

### 11. 🟠 Several referenced doc pages 404
- `…/api-reference/sign-in/authorization/exchange-token-v1`
- `…/api-reference/sign-in/user-credentials/generate-presentation`
- `…/t3n/data-owner-guide/overview`

---

## D. Conceptual / model documentation gaps

### 12. 🟠 Revocation is never documented
- **Where:** [security-and-privacy](https://docs.terminal3.io/t3n/how-t3n-works/security-and-privacy) and the [FAQ](https://docs.terminal3.io/t3n/faq). Delegation and "Data Tokens" are headline features, yet no page describes how to **revoke** a token, credential, or agent grant, or how a verifier checks revocation. (`@terminal3/revoke_vc` exists on npm but is undocumented on the site.)

### 13. 🟡 Agent → TEE-contract invocation / delegation is undocumented
- **Where:** [tee-contracts](https://docs.terminal3.io/t3n/how-t3n-works/tee-contracts). The page says "authorization checks" run inside the enclave but never specifies how an agent authenticates to invoke a contract, the permission-grant data structure, or the contract-manifest schema for allowed hosts/functions.

### 14. 🔵 FAQ is near-empty
- **Where:** [FAQ](https://docs.terminal3.io/t3n/faq) — only 4 Q&As (DID, privacy, MCP, Agent). Nothing on getting started, API keys, token claiming, sandbox access, MCP/SDK access, pricing, or supported languages.

### 15. 🔵 Cryptographic claims referenced but unexplained
- "Quantum-proof threshold decryption" / ML-KEM key-shard distribution (t-of-n across TEE nodes) is named but never explained; Regional Subnet cross-region interoperability is left unspecified.

---

## E. Selective disclosure & presentation (found while building the agent)

### 16. 🔴 No holder-side "derive / generate presentation" is exported by the public SDK
- **Where:** `@terminal3/bbs_vc`, `@terminal3/verify_vp`. The packages export issuance (`createBbsCredential`) and verification (`verifyBbsVc`, `verifyPresentation`, `verifyBbsVpW3c`), plus low-level W3C bbs-2023 primitives — but **no single function that turns a `SignedCredential` into a selectively-disclosed `PartialCredential`** (the holder's core action). `verifyPresentation` consumes derived presentations, yet nothing public produces them.
- **Impact:** The headline capability — an agent disclosing a subset of claims — is not achievable with documented calls. We implemented the derive ourselves by composing `getMessages` with `@mattrglobal/bbs-signatures`' `blsCreateProof`. Otherwise, presentation generation appears to require the (gated) hosted "Generate Presentation" API.

### 17. 🟠 BBS verification nonce is hardcoded to `"nonce"` — no replay protection at the BBS layer
- **Where:** `@terminal3/verify_vp` → `verifyBbsVpW3c` and the `BbsPlusSignature2020Proof` branch of `verifyPresentation` both call `blsVerifyProof({ …, nonce: Buffer.from('nonce','utf8') })`.
- **Impact:** A verifier cannot bind a presentation to a fresh challenge, so the same derived proof can be replayed. Replay resistance must be added at a higher protocol layer (this project binds each session with an agent-signed challenge + a user-signed Data Token).

### 18. 🟡 `@terminal3/bbs_vc` README example has a wrong import and inconsistent variables
- **Where:** npm `@terminal3/bbs_vc` README "Usage": `import { … } from '@terminal3/bbc_vc';` — the package is `bbs_vc`, not `bbc_vc`. The snippet also mixes undeclared variables (`bbsIssuer`, `userDid`, `cred_subject` vs the earlier `issuer`, `holderDid`) and calls `verifyBbsVC` (the export is `verifyBbsVc`).

### 19. 🔵 `verifyBbsVpW3c` documentation describes the wrong cryptosuite
- **Where:** `@terminal3/verify_vp` `src/verifyBbsVpW3c.ts` JSDoc: "verify a signed selective disclosure derived document (credential) with **ECDSA-SD** procedures … byte array for the issuers **P256** public key". The function actually verifies **BBS** (BLS12-381). Copy-pasted documentation that misleads integrators about the key type and suite.

---

*Living document — appended to as the build progresses.*
