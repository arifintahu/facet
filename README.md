# Facet

*Reveal one facet of your identity; keep the rest dark.*

**An MCP server that gives any AI agent a Terminal 3 verifiable identity, so it can transact on a user's behalf by proving facts about them — without ever exposing the underlying personal data.**

Built for the [Terminal 3 Agent Dev Kit Bounty Challenge](https://dorahacks.io/hackathon/t3adkdevchallengebeta/detail) on the Terminal 3 **Agent Auth SDK**.

---

## The problem

AI agents are starting to act and transact for us — booking, buying, onboarding, filing. Today that forces a bad choice:

- **Give the agent your raw data** (ID number, birthdate, full KYC profile) so it can pass a check — a privacy and liability disaster, or
- **Don't** — and the agent can't do anything gated behind "are you a real, eligible person?"

Terminal 3's Agent Auth SDK breaks that trade-off: an agent can hold a **verifiable identity** and present **selectively-disclosed credentials** that prove a predicate ("over 18 **and** KYC-passed") while revealing *nothing else*. This project turns that capability into a drop-in **MCP server** any agent (Claude included) can use, wrapped in a real security model: user-signed, scoped, revocable **Data Tokens**, replay-resistant sessions, and a tamper-evident audit log.

## What it does (the demo)

A mock **age- and KYC-gated marketplace**. The user holds a "T3 Verified Identity" credential containing `ageOver18, ageOver21, kycStatus, kycLevel, birthDate, documentNumber, givenName, familyName, …`. The agent buys a restricted item:

```
$ npm run demo

[4] Agent buys a bottle of Barolo (age + KYC gated)
  ✅ APPROVED — order ORD-a5308163af5e
     disclosed: {"id":"did:ethr:0x34b9…","ageOver18":true,"kycStatus":"passed"}
    ↳ note: birthDate / documentNumber / name were NOT disclosed.

[5] User revokes the grant
[6] Agent tries to buy again
  ⛔ agent declined to present: No active Data Token authorizes this disclosure
```

Birthdate, ID number, and name **never leave the holder** — the verifier learns only the two predicates it needs, proven cryptographically.

## How it uses the Terminal 3 Agent Auth SDK

| Step | SDK surface used |
| --- | --- |
| Agent / user / issuer identity | `@terminal3/vc_core` `DID`, `randomKeyBls`; `@terminal3/bbs_vc` `BbsDID`, `bbsDidFromPublicKey`; `did:ethr` for key-bound actors |
| Issue a verifiable identity credential | `@terminal3/bbs_vc` `createBbsCredential` (BBS+ / `bbs-2023`) |
| **Selective disclosure** (holder derive) | composed from `@terminal3/bbs_vc` `getMessages` + `@mattrglobal/bbs-signatures` `blsCreateProof` (the SDK ships no holder-derive — see [`docs/BUGS.md`](docs/BUGS.md) #16) |
| Verify the presentation | `@terminal3/verify_vp` `verifyPresentation` |
| Hosted network DID | `GET /v1/did` (attempted; currently gated — see Limitations) |

The **sandbox test token** is used as the user's `secp256k1` key — it is both attempted as the API token and used to sign Data Tokens, so it is meaningful even while the hosted API is unavailable.

## Quickstart

Requires Node 20+ (developed on Node 22).

```bash
npm install
cp .env.example .env        # optional: paste your T3 sandbox token as T3_API_KEY
npm test                    # 16 tests: crypto loop + full security model
npm run demo                # the end-to-end story, in one process
```

Other commands:

```bash
npm run verifier            # start the mock marketplace verifier (HTTP)
npm run cli -- setup        # create identities + issue the credential
npm run cli -- grant        # user signs a Data Token
npm run cli -- buy "Wine"   # agent attempts a gated purchase
npm run cli -- audit        # print the tamper-evident audit log
```

### Use it from Claude (MCP)

A project-scoped [`.mcp.json`](.mcp.json) is included. From Claude Code in this directory the `facet` server is auto-discovered; or register it manually:

```bash
claude mcp add facet -- npx tsx src/agent/mcp-server.ts
```

Then ask Claude: *"Show me your agent identity, grant yourself a data token, and buy a bottle of whisky."* It will call `get_agent_identity`, `issue_data_token`, and `request_purchase`, and you'll see it prove eligibility without leaking PII. See [`docs/DEMO.md`](docs/DEMO.md).

**Tools:** `get_agent_identity`, `get_marketplace_policy`, `list_data_tokens`, `issue_data_token`, `request_purchase`, `present_proof`, `revoke_data_token`, `revoke_all_data_tokens`, `get_audit_log`.

## Architecture

```
            issues BBS+ VC                  user-signed Data Token (scope/exp/uses)
  Issuer ───────────────────▶ Holder/User ──────────────────────────▶ Agent (Passport)
 (BLS did:key)               (did:ethr,                                 (did:ethr)
                              holds full PII)                              │
                                                                          │ derive selective-disclosure VP
                                                                          │ + sign verifier challenge
                                                                          ▼
                                                                    Verifier (marketplace)
                                                                    verifyPresentation + policy
                                                                    + replay/revocation/scope checks
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and data shapes.

## Security model

The 40%-weighted axis. The verifier enforces **every** property independently of the agent:

1. **Minimal disclosure** — only required claims are revealed; PII is cryptographically absent yet the proof verifies.
2. **Scope enforcement** — the agent can only disclose claims inside an active Data Token; over-disclosure is rejected by a PII guard.
3. **Validity window** — expired Data Tokens are refused.
4. **Revocation** — a revoked grant is denied even with a fresh challenge (the flow T3N's docs omit).
5. **Integrity** — any tampered claim fails BBS verification.
6. **Replay resistance** — a one-time verifier challenge is bound into an agent-signed session (compensating for the SDK's hardcoded BBS nonce, [`docs/BUGS.md`](docs/BUGS.md) #17).
7. **Holder/agent binding** — the Data Token's audience must equal the responding agent, proven by an agent signature.
8. **Tamper-evident, PII-free audit** — a hash-chained log records claim *names* and decisions, never values.

Each property has a dedicated test in [`test/agent-flow.test.ts`](test/agent-flow.test.ts).

**Stability:** the core selective-disclosure loop is fully local and deterministic — it does **not** depend on Terminal 3's servers being reachable, so the demo never flakes on network conditions.

## Mapping to the judging criteria

- **Problem (30%)** — trust + privacy for agentic transactions: prove eligibility without surrendering identity. Big, current, and unsolved by today's "share everything or do nothing" agents.
- **Stability & security (40%)** — eight enforced security properties with tests; fully-local crypto; least-privilege agent surface; no secrets in code; graceful degradation when the hosted API is down.
- **Creativity (30%)** — the docs reference MCP but ship no MCP code; this is (to our knowledge) the first MCP wrapper of the T3 Agent Auth SDK, implementing the missing holder-derive **and** the undocumented revocation flow, faithful to T3N's own "Data Token" and "Smart Verifiable Credential" model.

## Bug & documentation-gap report

While building this we kept a detailed log for the **Bug Discovery** track: [`docs/BUGS.md`](docs/BUGS.md) — 19 findings spanning onboarding (test token returns 401, dashboard under maintenance), the SDK (no exported holder-derive, hardcoded BBS nonce, vulnerable transitive deps, README errors), broken links, and conceptual gaps (revocation undocumented).

## Limitations (honest notes)

- **Hosted API gated.** During the challenge window the documented `GET /v1/did` returns `401` for the claimed sandbox token and the dashboard is under maintenance, so on-network agent registration and credential storage are attempted but not relied upon.
- **Holder-derive composed locally.** The public SDK exports issue + verify but not a selective-disclosure derive; we compose it from SDK primitives + `@mattrglobal/bbs-signatures`, verified by T3's own `verifyPresentation`.
- **Demo convenience.** `issue_data_token` / `revoke_data_token` are exposed as tools so the flow is self-contained; in production these are user-authenticated actions performed out-of-band, not agent-callable.
- **On-chain revocation.** The SDK's `revoke_vc` needs a deployed registry + provider the sandbox doesn't expose; revocation is enforced at the authorization layer instead.

## License

MIT — see [`LICENSE`](LICENSE).
