# Demo guide & video storyboard

Two ways to show this off: the **one-command CLI story**, and **driving the agent from Claude over MCP**.

## A. One-command CLI story (≈30s)

```bash
npm install
npm run demo
```

Narrate the seven beats it prints:

1. **Identities** — agent, user (keyed from the **T3 sandbox token**), and issuer DIDs.
2. **Credential** — the issuer gives the user a credential containing real PII (birthdate, ID number, name).
3. **Grant** — the user signs a *Data Token*: scoped (`ageOver18, kycStatus`), time-boxed, usage-limited, revocable.
4. **Purchase — APPROVED** — the agent buys age-gated wine, disclosing only `{ageOver18: true, kycStatus: "passed"}`. **Point out:** birthdate / ID / name are *not* in the disclosure.
5. **Revoke** — the user pulls the grant.
6. **Purchase — DENIED** — the agent can no longer present.
7. **Audit** — a hash-chained, PII-free log; `chain integrity: OK`.

## B. Driving the agent from Claude (the headline)

### 1. Register the MCP server

A project-scoped `.mcp.json` is already in the repo root:

```json
{
  "mcpServers": {
    "facet": { "command": "npx", "args": ["tsx", "src/agent/mcp-server.ts"] }
  }
}
```

- **Claude Code:** open this folder; approve the `facet` server. Or: `claude mcp add facet -- npx tsx src/agent/mcp-server.ts`
- **Claude Desktop:** add the same block to `claude_desktop_config.json` (use an absolute path to `src/agent/mcp-server.ts` and set the working directory to this repo).

### 2. Suggested prompts

> "What's your agent identity? Then show me the marketplace policy."

→ `get_agent_identity`, `get_marketplace_policy` (note `userFromSandboxToken: true`, hosted DID `401`).

> "Grant yourself a data token for the marketplace, then buy a bottle of whisky."

→ `issue_data_token`, then `request_purchase` → **approved**, `disclosed: {id, ageOver18, kycStatus}`.

> "Prove you're over 18 without buying anything, and show me exactly what was disclosed."

→ `present_proof` → `cryptographicallyValid: true`, PII absent.

> "Now revoke all my grants and try to buy again."

→ `revoke_all_data_tokens`, `request_purchase` → **denied**. (Revoking a *single* grant while another is still active will approve via the other — that's correct; `revoke_all_data_tokens` cuts the agent off entirely. Each `request_purchase` also returns `usedToken` so you know which grant was used.)

> "Show me the audit log and confirm it hasn't been tampered with."

→ `get_audit_log` → `chainValid: true`.

### 3. Recording tips

- Split screen: Claude on the left, a terminal running `npm run cli -- audit` / `status` on the right to show shared state.
- Zoom on the `disclosed` object during the approved purchase — the whole point is what's *missing* (no birthdate/ID).
- Show the `403` body from the HTTP verifier for a denied/over-disclosing attempt: start `npm run verifier`, then `curl`-post an envelope (see `scripts/smoke-verifier.ts`).

## C. HTTP verifier (optional, shows a real network boundary)

```bash
npm run verifier               # listens on http://localhost:4555
curl http://localhost:4555/policy
curl http://localhost:4555/challenge
```

`POST /verify` with a `PresentationEnvelope` returns `200` + an order id when approved, `403` + reasons when denied. `POST /revoke` accepts a user-signed `{ jti, userDid, signature }`.
