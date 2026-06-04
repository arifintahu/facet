/**
 * App-level revocation for Data Tokens (and credentials by id).
 *
 * The SDK's `revoke_vc` (`revokeVC` / `isRevoked`) requires an on-chain registry
 * contract plus an ethers provider, which the sandbox does not expose
 * (see docs/BUGS.md). We model revocation at the authorization layer instead —
 * which is also the revocation flow T3N's own docs omit (BUGS.md #12).
 */
export interface RevocationEntry {
  id: string;
  at: string;
  reason?: string;
}

export class RevocationRegistry {
  private readonly revoked = new Map<string, { at: string; reason?: string }>();

  revoke(id: string, reason?: string): void {
    if (!this.revoked.has(id)) {
      this.revoked.set(id, { at: new Date().toISOString(), reason });
    }
  }

  isRevoked(id: string): boolean {
    return this.revoked.has(id);
  }

  list(): RevocationEntry[] {
    return [...this.revoked.entries()].map(([id, v]) => ({ id, at: v.at, reason: v.reason }));
  }

  toJSON(): Record<string, { at: string; reason?: string }> {
    return Object.fromEntries(this.revoked);
  }

  static fromJSON(obj: Record<string, { at: string; reason?: string }> | undefined): RevocationRegistry {
    const r = new RevocationRegistry();
    for (const [id, v] of Object.entries(obj ?? {})) r.revoke(id, v.reason);
    return r;
  }
}
