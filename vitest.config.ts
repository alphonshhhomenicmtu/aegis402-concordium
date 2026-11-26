import path from "node:path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@aegis402/core": path.resolve(__dirname, "packages/core/src/index.ts"),
      "@aegis402/gateway/mcp": path.resolve(__dirname, "packages/gateway/src/mcpServer.ts"),
      "@aegis402/gateway": path.resolve(__dirname, "packages/gateway/src/app.ts"),
    },
  },
  test: {
    environment: "node",
    testTimeout: 25_000,
    hookTimeout: 25_000,
  },
});
