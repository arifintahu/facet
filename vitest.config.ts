import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["test/**/*.test.ts"],
    // BBS+ / WASM init can be slow on first use.
    testTimeout: 20000,
    hookTimeout: 20000,
  },
});
