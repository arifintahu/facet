# Submission — Verifiable Agent Passport

**Track:** $300 — Best Agent utilising Terminal 3 Agent Auth SDK (also submitting to the $200 Bug Discovery track — see [`BUGS.md`](BUGS.md)).
**Contact:** miftahul97@gmail.com

## One-liner

An MCP server that gives any AI agent a Terminal 3 verifiable identity, letting it transact on a user's behalf by proving facts about them (e.g. "over 18 and KYC-passed") through selective-disclosure credentials — without ever exposing the underlying personal data — under scoped, revocable, user-signed Data Tokens.

## The problem we solve (30%)

Agents that act for us currently must either receive our raw identity data (a privacy and liability hazard) or be locked out of anything gated behind real-person/eligibility checks. The Terminal 3 Agent Auth SDK dissolves that trade-off with verifiable, selectively-disclosable credentials. We package that into something every agent ecosystem can use today — an MCP server — and wrap it in the authorization and accountability a real deployment needs.

## What we built

- A **TypeScript MCP server** (`t3-agent-passport`) exposing 8 tools: `get_agent_identity`, `get_marketplace_policy`, `list_data_tokens`, `issue_data_token`, `request_purchase`, `present_proof`, `revoke_data_token`, `get_audit_log`.
- A **mock age- + KYC-gated marketplace** verifier and a **CLI** so the whole story runs with `npm run demo` and inside Claude.
- A faithful implementation of T3N's **Data Token** (user-signed, scoped, time-boxed, usage-limited, revocable) and **Smart Verifiable Credential** (attribute-condition disclosure) concepts.

## How it uses the Agent Auth SDK

Issues a BBS+ credential with `@terminal3/bbs_vc` `createBbsCredential`; identities via `@terminal3/vc_core` (`DID`, `randomKeyBls`) and `BbsDID`; verifies presentations with `@terminal3/verify_vp` `verifyPresentation`. The **holder selective-disclosure derive** — which the public SDK does not export — is composed from the SDK's own `getMessages` plus `@mattrglobal/bbs-signatures` `blsCreateProof`, and is accepted by Terminal 3's own verifier. The T3 **sandbox token** is used as the user's signing key.

## Stability & security (40%)

Eight properties, each enforced by the verifier independently of the agent and each covered by a test:
minimal disclosure · scope enforcement + PII guard · validity window · revocation · integrity · replay resistance (agent-signed challenge) · agent/audience binding · tamper-evident PII-free audit.

The selective-disclosure crypto is **fully local and deterministic** — the demo does not depend on Terminal 3's servers, so it cannot flake. 15 automated tests; clean `tsc --strict`; no secrets in source; graceful degradation when the hosted API is down.

## Creativity (30%)

To our knowledge the **first MCP wrapper of the Terminal 3 Agent Auth SDK** (the docs name MCP but ship no code). It also implements the **holder-derive the SDK is missing** and the **revocation flow the docs omit**, and binds presentations to a verifier challenge to overcome the SDK's hardcoded BBS nonce — all while staying faithful to T3N's published security model.

## Run it

```bash
npm install
npm test          # 15 tests
npm run demo      # end-to-end story
# In Claude: open the repo (auto-detects .mcp.json) and ask the agent to grant itself a
# token and buy age-restricted wine — watch it prove eligibility without leaking PII.
```

## Bug & documentation-gap report

19 findings in [`BUGS.md`](BUGS.md): onboarding (sandbox token → `401`, dashboard under maintenance, no error bodies), SDK (no exported holder-derive, hardcoded BBS nonce, vulnerable transitive deps, README import typo), broken doc links, and conceptual gaps (revocation and agent→TEE invocation undocumented, near-empty FAQ).

## Repo map

`README.md` (overview) · `docs/ARCHITECTURE.md` (design) · `docs/DEMO.md` (demo + MCP setup) · `docs/BUGS.md` (bug bounty) · `src/` (implementation) · `test/` (security tests) · `scripts/` (executable spikes that prove the crypto).
