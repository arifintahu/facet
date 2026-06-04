import http from "node:http";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { Verifier } from "./verifier";
import { marketplacePolicy } from "./policy";
import { RevocationRegistry } from "../t3/revocation";
import { config } from "../config";
import type { PresentationEnvelope } from "../types";

async function readJson<T>(req: http.IncomingMessage): Promise<T> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  if (chunks.length === 0) return {} as T;
  return JSON.parse(Buffer.concat(chunks).toString("utf8")) as T;
}

function send(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

/** Wrap a Verifier in a small HTTP API: /challenge, /verify, /revoke, /policy, /health. */
export function createVerifierServer(verifier: Verifier): http.Server {
  return http.createServer((req, res) => {
    void (async () => {
      try {
        const url = new URL(req.url ?? "/", "http://localhost");
        if (req.method === "GET" && url.pathname === "/health") {
          return send(res, 200, { status: "ok", verifier: verifier.verifierId });
        }
        if (req.method === "GET" && url.pathname === "/policy") {
          return send(res, 200, {
            verifierId: marketplacePolicy.verifierId,
            purpose: marketplacePolicy.purpose,
            requiredClaims: marketplacePolicy.requiredClaims,
            forbiddenClaims: marketplacePolicy.forbiddenClaims ?? [],
          });
        }
        if (req.method === "GET" && url.pathname === "/challenge") {
          return send(res, 200, verifier.createChallenge());
        }
        if (req.method === "POST" && url.pathname === "/verify") {
          const env = await readJson<PresentationEnvelope>(req);
          const outcome = await verifier.evaluate(env);
          return send(res, outcome.approved ? 200 : 403, outcome);
        }
        if (req.method === "POST" && url.pathname === "/revoke") {
          const { jti, userDid, signature } = await readJson<{
            jti: string;
            userDid: string;
            signature: string;
          }>(req);
          const ok = verifier.revokeByUser(jti, userDid, signature);
          return send(res, ok ? 200 : 400, { revoked: ok });
        }
        send(res, 404, { error: "not found" });
      } catch (e) {
        send(res, 400, { error: (e as Error).message });
      }
    })();
  });
}

/** Start a marketplace verifier on the configured port. */
export function startVerifier(port = config.VERIFIER_PORT): {
  server: http.Server;
  revocation: RevocationRegistry;
} {
  const revocation = new RevocationRegistry();
  const verifier = new Verifier(marketplacePolicy, revocation);
  const server = createVerifierServer(verifier);
  server.listen(port, () => {
    console.error(`🛡️  t3-marketplace verifier listening on http://localhost:${port}`);
  });
  return { server, revocation };
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (invokedDirectly) {
  startVerifier();
}
