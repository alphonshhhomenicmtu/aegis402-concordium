import { describe, expect, it } from "vitest";
import { createAegisMcpServer } from "@aegis402/gateway/mcp";

describe("Aegis402 Custom MCP Server", () => {
  it("instantiates cleanly and exposes all Aegis402 compliance/verification tools", () => {
    const server = createAegisMcpServer({ network: "testnet" });
    expect(server).toBeDefined();
    // Registered tool map exists on internal MCP server instance
    const registered = (server as unknown as { _registeredTools?: Record<string, unknown> })
      ._registeredTools;
    expect(registered).toBeDefined();
    expect(Object.keys(registered ?? {})).toEqual(
      expect.arrayContaining([
        "verify_counterparty_badge",
        "verify_cross_chain_cis8_binding",
        "issue_zkp_access_challenge",
        "inspect_live_testnet_contracts",
        "run_adversarial_breaker_check",
        "export_article12_audit_bundle",
      ]),
    );
  });
});
