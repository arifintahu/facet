/** Throwaway: boot the verifier on an ephemeral port, hit each endpoint, exit. */
import { createVerifierServer } from "../src/verifier/server";
import { Verifier } from "../src/verifier/verifier";
import { marketplacePolicy } from "../src/verifier/policy";
import { RevocationRegistry } from "../src/t3/revocation";

const verifier = new Verifier(marketplacePolicy, new RevocationRegistry());
const server = createVerifierServer(verifier);
await new Promise<void>((resolve) => server.listen(0, resolve));
const addr = server.address();
const port = typeof addr === "object" && addr ? addr.port : 0;
const base = `http://localhost:${port}`;

console.log("listening on", base);
console.log("health   :", JSON.stringify(await (await fetch(`${base}/health`)).json()));
console.log("policy   :", JSON.stringify(await (await fetch(`${base}/policy`)).json()));
console.log("challenge:", JSON.stringify(await (await fetch(`${base}/challenge`)).json()));
console.log("404      :", (await fetch(`${base}/nope`)).status);

server.close();
