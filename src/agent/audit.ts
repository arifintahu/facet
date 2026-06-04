import { createHash } from "node:crypto";
import { stableStringify } from "../protocol";
import type { AuditEntry } from "../types";

const GENESIS = "GENESIS";

/** Append-only, hash-chained, PII-free audit log. Each entry hashes the prior
 *  entry's hash, so any tampering breaks the chain. Callers pass claim NAMES
 *  and decisions in `detail` — never raw PII. */
export class AuditLog {
  private readonly entries: AuditEntry[] = [];

  append(actor: string, action: string, detail: Record<string, unknown>): AuditEntry {
    const seq = this.entries.length;
    const prevHash = seq === 0 ? GENESIS : this.entries[seq - 1]!.hash;
    const ts = new Date().toISOString();
    const hash = createHash("sha256")
      .update(stableStringify({ seq, ts, actor, action, detail, prevHash }))
      .digest("hex");
    const entry: AuditEntry = { seq, ts, actor, action, detail, prevHash, hash };
    this.entries.push(entry);
    return entry;
  }

  all(): AuditEntry[] {
    return this.entries.map((e) => ({ ...e }));
  }

  /** Recompute the chain and confirm no entry was altered or reordered. */
  verifyChain(): boolean {
    let prev = GENESIS;
    for (const e of this.entries) {
      if (e.prevHash !== prev) return false;
      const expected = createHash("sha256")
        .update(
          stableStringify({
            seq: e.seq,
            ts: e.ts,
            actor: e.actor,
            action: e.action,
            detail: e.detail,
            prevHash: e.prevHash,
          }),
        )
        .digest("hex");
      if (expected !== e.hash) return false;
      prev = e.hash;
    }
    return true;
  }
}
