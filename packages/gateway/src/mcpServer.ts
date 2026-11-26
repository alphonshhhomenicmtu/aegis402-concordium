#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  Aegis402FirewallEngine,
  ConcordiumChainClient,
  ConcordiumRegistryClient,
  executeBreakerScenario,
  type ConcordiumNetworkId,
} from "@aegis402/core";

export function createAegisMcpServer(opts?: {
  network?: ConcordiumNetworkId;
  engine?: Aegis402FirewallEngine;
}): McpServer {
  const network = opts?.network ?? "testnet";
  const engine = opts?.engine ?? new Aegis402FirewallEngine({ network });
  const registry = engine.registryClient;
  const chainClient = new ConcordiumChainClient(network);

  const server = new McpServer({
    name: "aegis402-concordium-mcp",
    version: "0.1.0",
  });

  const okJson = (data: unknown) => ({
    content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
  });

  server.tool(
    "verify_counterparty_badge",
    "Verify a CIS-8004 Verified by Concordium badge on Testnet/Mainnet including on-chain status, Agent Card SHA-256 hash match, and optional CIS-8 external EVM/Solana key binding.",
    {
      tokenAddress: z.string().min(4).describe("Base58 CIS-2 badge address, e.g. JyP9YMpZiLonUUpnUG9Xc"),
      network: z.enum(["testnet", "mainnet", "devnet"]).optional().default("testnet"),
      expectedNamespace: z.string().optional().describe("Optional CIS-8 CAIP-2 namespace e.g. eip155:1 or solana:mainnet"),
      expectedPublicKeyHex: z.string().optional().describe("Optional hex external public key without 0x prefix"),
    },
    async ({ tokenAddress, network: reqNet, expectedNamespace, expectedPublicKeyHex }) => {
      const expectedCis8Key =
        expectedNamespace && expectedPublicKeyHex
          ? { namespace: expectedNamespace, publicKeyHex: expectedPublicKeyHex }
          : undefined;
      return okJson(
        await registry.verifyAgentBadge({
          tokenAddress,
          network: reqNet,
          expectedCis8Key,
        }),
      );
    },
  );

  server.tool(
    "verify_cross_chain_cis8_binding",
    "Resolve a CIS-8 external EVM/Solana key binding via Concordium Agent Registry MCP.",
    {
      namespace: z.string().describe("CAIP-2 namespace e.g. eip155:8453 or solana:mainnet"),
      keyType: z.string().describe("secp256k1-compressed | secp256k1-uncompressed | ed25519"),
      publicKeyHex: z.string().describe("Raw public key hex without 0x"),
      network: z.enum(["testnet", "mainnet", "devnet"]).optional().default("testnet"),
    },
    async ({ namespace, keyType, publicKeyHex, network: reqNet }) => {
      return okJson(
        await registry.ownerOfKey({
          namespace,
          keyType,
          publicKeyHex,
          network: reqNet,
        }),
      );
    },
  );

  server.tool(
    "issue_zkp_access_challenge",
    "Issue an IdStatementBuilder zero-knowledge proof challenge for Verify & Access compliance gating.",
    {
      minAge: z.number().int().min(0).max(120).optional().default(18),
      requireEuResidency: z.boolean().optional().default(false),
    },
    async ({ minAge, requireEuResidency }) => {
      return okJson(engine.zkpGate.issueChallenge({ minAge, requireEuResidency }));
    },
  );

  server.tool(
    "inspect_live_testnet_contracts",
    "Query Concordium Testnet gRPC v2 consensus status plus live CIS-8004 <12802,0> & CIS-8 <12801,0> contract info.",
    {},
    async () => okJson(await chainClient.queryLiveChainSnapshot()),
  );

  server.tool(
    "run_adversarial_breaker_check",
    "Execute a named adversarial exploit scenario against the Aegis402 fail-closed policy firewall.",
    {
      attackId: z.enum([
        "rogue-unbound-key",
        "tampered-agent-card",
        "revoked-agent-badge",
        "invalid-zkp-challenge",
        "expired-overamount-x402",
      ]),
    },
    async ({ attackId }) => okJson(await executeBreakerScenario(engine, attackId)),
  );

  server.tool(
    "export_article12_audit_bundle",
    "Export the EU AI Act Article 12 SHA-256 sealed compliance audit ledger.",
    {},
    async () => okJson(engine.auditLedger.exportBundleJson()),
  );

  void ConcordiumRegistryClient;
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const server = createAegisMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
