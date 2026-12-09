import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  Aegis402FirewallEngine,
  ARTICLE12_FIELD_MAPPING,
  CONCORDIUM_BADGE_EXTENSION_URI,
  CONCORDIUM_NETWORKS,
  CONCORDIUM_TESTNET_EXPLORER_CONTRACTS,
  ConcordiumRegistryClient,
  DEFAULT_PUBLIC_AGENT_CARD_URI,
  runOfflineTestnetPreflight,
  type Article12AuditRecord,
  type Article12ChainVerificationResult,
} from "@aegis402/core";
import { createAegisGatewayApp } from "@aegis402/gateway";
import { createAegisMcpServer } from "@aegis402/gateway/mcp";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aegis402-final-audit-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Final 15H Judge Rubric Audit — API Verification, Offline CLI Verifier & Resilience", () => {
  it("exposes Concordium Testnet CCDExplorer contracts on /health and live chain verification on /api/audit/verify", async () => {
    const engine = new Aegis402FirewallEngine({ network: "testnet" });
    const { app } = createAegisGatewayApp({ engine });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

    try {
      // Populate 1 ALLOW (guided demo) + 1 DENY (breaker)
      const demoRes = await fetch(`${baseUrl}/api/demo/sponsored-call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chain: "evm", minAge: 18 }),
      });
      expect(demoRes.status).toBe(200);

      const brkRes = await fetch(`${baseUrl}/api/breaker/run`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ attackId: "replayed-intent-signature" }),
      });
      expect(brkRes.status).toBe(200);

      const healthRes = await fetch(`${baseUrl}/health`);
      expect(healthRes.status).toBe(200);
      const health = (await healthRes.json()) as {
        ok: boolean;
        explorerContracts: { cis8004: string; cis8: string };
        auditChainValid: boolean;
        auditRecordCount: number;
      };
      expect(health.ok).toBe(true);
      expect(health.explorerContracts).toEqual(CONCORDIUM_TESTNET_EXPLORER_CONTRACTS);
      expect(health.auditChainValid).toBe(true);
      expect(health.auditRecordCount).toBe(2);

      const verifyRes = await fetch(`${baseUrl}/api/audit/verify`);
      expect(verifyRes.status).toBe(200);
      const verified = (await verifyRes.json()) as {
        ok: boolean;
        totalRecords: number;
        headHash: string;
        chainIntegrity: Article12ChainVerificationResult;
        article12FieldMapping: typeof ARTICLE12_FIELD_MAPPING;
      };
      expect(verified.ok).toBe(true);
      expect(verified.totalRecords).toBe(2);
      expect(verified.headHash).toMatch(/^[0-9a-f]{64}$/);
      expect(verified.chainIntegrity.valid).toBe(true);
      expect(verified.chainIntegrity.checkedCount).toBe(2);
      expect(verified.chainIntegrity.firstSeq).toBe(1);
      expect(verified.chainIntegrity.lastSeq).toBe(2);
      expect(verified.article12FieldMapping).toEqual(ARTICLE12_FIELD_MAPPING);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("verifies intact Article 12 bundles and rejects tampered bundles via CLI verify-audit-bundle", async () => {
    const engine = new Aegis402FirewallEngine({ network: "testnet" });
    const { app } = createAegisGatewayApp({ engine });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

    try {
      await fetch(`${baseUrl}/api/demo/sponsored-call`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chain: "evm", minAge: 18 }),
      });
      await fetch(`${baseUrl}/api/breaker/run`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ attackId: "tampered-agent-card" }),
      });

      const exp = await fetch(`${baseUrl}/api/audit/export`);
      const bundle = (await exp.json()) as { records: Article12AuditRecord[] };

      const dir = makeTempDir();
      const intactPath = path.join(dir, "intact-bundle.json");
      fs.writeFileSync(intactPath, JSON.stringify(bundle, null, 2), "utf8");

      const cliDist = path.resolve(process.cwd(), "packages/gateway/dist/cli.js");
      const okOut = execFileSync(process.execPath, [cliDist, "verify-audit-bundle", intactPath], {
        encoding: "utf8",
      });
      const parsedOk = JSON.parse(okOut) as {
        recordCount: number;
        verification: Article12ChainVerificationResult;
      };
      expect(parsedOk.recordCount).toBe(2);
      expect(parsedOk.verification.valid).toBe(true);

      // Tamper record #2 and verify CLI exits non-zero with exact brokenAtSeq
      const tamperedBundle = structuredClone(bundle);
      tamperedBundle.records[1]!.reasonCode = "FORGED_ALLOW";
      const tamperedPath = path.join(dir, "tampered-bundle.json");
      fs.writeFileSync(tamperedPath, JSON.stringify(tamperedBundle, null, 2), "utf8");

      let failedExitCode = 0;
      let failedStdout = "";
      try {
        execFileSync(process.execPath, [cliDist, "verify-audit-bundle", tamperedPath], {
          encoding: "utf8",
        });
      } catch (err) {
        const execErr = err as { status?: number; stdout?: string };
        failedExitCode = execErr.status ?? 0;
        failedStdout = String(execErr.stdout ?? "");
      }
      expect(failedExitCode).toBe(1);
      const parsedFail = JSON.parse(failedStdout) as {
        verification: Article12ChainVerificationResult;
      };
      expect(parsedFail.verification.valid).toBe(false);
      expect(parsedFail.verification.brokenAtSeq).toBe(2);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("registers verify_article12_audit_chain alongside all 8 prior MCP tools", () => {
    const server = createAegisMcpServer({ network: "testnet" });
    const registered = (server as unknown as { _registeredTools?: Record<string, unknown> })
      ._registeredTools;
    expect(Object.keys(registered ?? {})).toEqual(
      expect.arrayContaining([
        "verify_counterparty_badge",
        "verify_cross_chain_cis8_binding",
        "issue_zkp_access_challenge",
        "build_request_intent_message",
        "verify_request_intent_signature",
        "inspect_live_testnet_contracts",
        "run_adversarial_breaker_check",
        "export_article12_audit_bundle",
        "verify_article12_audit_chain",
      ]),
    );
  });

  it("discovers a fallback Active CIS-8004 badge when the preferred third-party card returns HTTP 404", async () => {
    const cfg = CONCORDIUM_NETWORKS.testnet;
    const ownerAcct = "3SQn8dD43i4PtyJe9Chz4VStWxRc8CH6b2LBqpUhdhz49Nuy11";
    const goodAddr = "JyP9GoodFallbackBadge1";
    const goodCard = JSON.stringify({
      name: "Fallback Valid Agent",
      capabilities: {
        extensions: [
          {
            uri: CONCORDIUM_BADGE_EXTENSION_URI,
            params: {
              tokenAddress: `${cfg.caip2}/cis-2:${goodAddr}`,
              owner: { account: `${cfg.caip2}:${ownerAcct}` },
              contracts: {
                cis8004: `${cfg.caip2}:${cfg.cis8004Contract.index}.${cfg.cis8004Contract.subindex}`,
              },
            },
          },
        ],
      },
    });
    const goodHash = crypto.createHash("sha256").update(goodCard, "utf8").digest("hex");

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes("/agents?")) {
        return new Response(JSON.stringify({ network: "testnet", count: 1, total: 100, agents: [] }), {
          status: 200,
        });
      }
      if (url.includes("/mcp") && init?.body) {
        const rpc = JSON.parse(String(init.body)) as {
          params: { name: string; arguments: Record<string, unknown> };
        };
        if (rpc.params.name === "agent_by_token_address" && rpc.params.arguments.token_address === "JyP9Dead404Badge") {
          return new Response(
            JSON.stringify({
              result: {
                content: [
                  {
                    text: JSON.stringify({
                      network: "testnet",
                      token_address: "JyP9Dead404Badge",
                      token_id: "1517",
                      owner_account: ownerAcct,
                      agent_uri: "https://example.invalid/deleted-card.json",
                      metadata_hash_hex: "a".repeat(64),
                      external_reference: null,
                      agent_wallet: null,
                      status: "Active",
                    }),
                  },
                ],
              },
            }),
            { status: 200 },
          );
        }
        if (
          (rpc.params.name === "agent_of" && rpc.params.arguments.token_id === 99) ||
          (rpc.params.name === "agent_by_token_address" && rpc.params.arguments.token_address === goodAddr)
        ) {
          return new Response(
            JSON.stringify({
              result: {
                content: [
                  {
                    text: JSON.stringify({
                      network: "testnet",
                      token_address: goodAddr,
                      token_id: "99",
                      owner_account: ownerAcct,
                      agent_uri: "https://example.invalid/good-card.json",
                      metadata_hash_hex: goodHash,
                      external_reference: {
                        kind: "Cis8",
                        contract_address: cfg.cis8Contract,
                        key: {
                          namespace: "eip155:84532",
                          key_type: "secp256k1-compressed",
                          public_key_hex: "02" + "11".repeat(32),
                        },
                      },
                      agent_wallet: ownerAcct,
                      status: "Active",
                    }),
                  },
                ],
              },
            }),
            { status: 200 },
          );
        }
      }
      if (url === "https://example.invalid/deleted-card.json") {
        return new Response("Not Found", { status: 404 });
      }
      if (url === "https://example.invalid/good-card.json") {
        return new Response(goodCard, { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const client = new ConcordiumRegistryClient({ defaultNetwork: "testnet", fetchFn: mockFetch });
    const discovered = await client.discoverLiveValidBadge({
      network: "testnet",
      preferredTokenAddresses: ["JyP9Dead404Badge"],
      requireCis8: true,
      maxCandidates: 3,
    });
    expect(discovered.badgeValid).toBe(true);
    expect(discovered.tokenAddress).toBe(goodAddr);
    expect(discovered.externalReference?.kind).toBe("Cis8");
    expect(discovered.checks.hashMatchesOnChain).toBe(true);
  });

  it("pins the live GitHub Pages Agent Card URI in offline preflight and emits zero secrets", async () => {
    expect(DEFAULT_PUBLIC_AGENT_CARD_URI).toBe(
      "https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json",
    );
    const report = await runOfflineTestnetPreflight();
    expect(report.ok).toBe(true);
    expect(report.stages.cis8004UpdateTxSigned).toBe(true);
    expect(report.stages.x402CcdSettled).toBe(true);
    expect(report.stages.x402PltUsdrSettled).toBe(true);
    expect(report.stages.article12AuditIntegrityOk).toBe(true);
    expect(JSON.stringify(report)).not.toContain("signKey");
  });
});
