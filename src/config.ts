import { z } from "zod";

// Load .env without a runtime dependency (Node >= 20.12 / 22).
// No-op if the file is absent; env may instead come from the shell.
try {
  (process as { loadEnvFile?: (path?: string) => void }).loadEnvFile?.();
} catch {
  /* .env is optional */
}

const EnvSchema = z.object({
  /** Terminal 3 sandbox token. Used as agent key material client-side, and
   *  attempted as the X-API-Token for the hosted REST API. */
  T3_API_KEY: z.string().min(1).optional(),
  /** Base URL for the hosted T3 REST API. */
  T3_BASE_URL: z.string().default("https://staging.terminal3.io"),
  /** Optional multi-tenant sub-client id. */
  T3_SUBCLIENT_ID: z.string().optional(),
  /** Port for the local mock-marketplace verifier service. */
  VERIFIER_PORT: z.coerce.number().int().positive().default(4555),
});

export const config = EnvSchema.parse(process.env);
export type Config = typeof config;

/** True when a token is present to attempt hosted-API calls. */
export const hasHostedApiKey = (): boolean => Boolean(config.T3_API_KEY);
