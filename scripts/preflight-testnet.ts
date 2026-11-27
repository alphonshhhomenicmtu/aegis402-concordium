#!/usr/bin/env tsx
/**
 * Aegis402 — Deterministic Offline Testnet Preflight & 3-Wallet Schema Validator
 *
 * Verifies the complete `run-live-testnet-demo.ts` flow offline with mock Concordium gRPC
 * responses (CIS-8004 <12802,0> Update signing, dual EVM+Solana CIS-8 proofs, ZKP sanctions
 * & age gate, and @x402/concordium V1 sponsored CCD + USDR PLT settlements) BEFORE touching
 * live Concordium Testnet.
 *
 * Usage:
 *   npm run preflight:testnet
 *   CONCORDIUM_OWNER_WALLET_JSON_PATH=/path/owner.export \
 *   CONCORDIUM_PAYER_WALLET_JSON_PATH=/path/payer.export \
 *   CONCORDIUM_SPONSOR_WALLET_JSON_PATH=/path/sponsor.export \
 *   npm run preflight:testnet
 *   CONCORDIUM_ACCOUNTS_BUNDLE_PATH=/path/3-accounts.json npm run preflight:testnet
 *
 * Security:
 *   - NEVER prints, logs, or persists private keys (`signKey`) or raw wallet files.
 */
import fs from "node:fs";
import path from "node:path";
import { runOfflineTestnetPreflight } from "../packages/core/src/index.js";

function readOptionalWalletFile(envName: string): string | undefined {
  const rawPath = process.env[envName]?.trim();
  if (!rawPath) return undefined;
  const resolved = path.resolve(rawPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Wallet file specified in ${envName} was not found at ${resolved}`);
  }
  return fs.readFileSync(resolved, "utf8");
}

function loadWalletInputs(): {
  mode: "ephemeral-mock-wallets" | "user-provided-wallets";
  ownerWalletJson?: string;
  payerWalletJson?: string;
  sponsorWalletJson?: string;
} {
  const bundlePath = process.env.CONCORDIUM_ACCOUNTS_BUNDLE_PATH?.trim();
  if (bundlePath) {
    const resolved = path.resolve(bundlePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Accounts bundle file not found at ${resolved}`);
    }
    const parsed = JSON.parse(fs.readFileSync(resolved, "utf8")) as {
      owner?: unknown;
      payer?: unknown;
      sponsor?: unknown;
    };
    if (!parsed.owner || !parsed.payer || !parsed.sponsor) {
      throw new Error(
        "CONCORDIUM_ACCOUNTS_BUNDLE_PATH JSON must contain { owner, payer, sponsor } wallet export objects.",
      );
    }
    return {
      mode: "user-provided-wallets",
      ownerWalletJson:
        typeof parsed.owner === "string" ? parsed.owner : JSON.stringify(parsed.owner),
      payerWalletJson:
        typeof parsed.payer === "string" ? parsed.payer : JSON.stringify(parsed.payer),
      sponsorWalletJson:
        typeof parsed.sponsor === "string" ? parsed.sponsor : JSON.stringify(parsed.sponsor),
    };
  }

  const ownerWalletJson = readOptionalWalletFile("CONCORDIUM_OWNER_WALLET_JSON_PATH");
  const payerWalletJson = readOptionalWalletFile("CONCORDIUM_PAYER_WALLET_JSON_PATH");
  const sponsorWalletJson = readOptionalWalletFile("CONCORDIUM_SPONSOR_WALLET_JSON_PATH");
  if (process.env.CONCORDIUM_WALLET_JSON_PATH?.trim()) {
    throw new Error(
      "CONCORDIUM_WALLET_JSON_PATH is not accepted. Set CONCORDIUM_OWNER_WALLET_JSON_PATH, CONCORDIUM_PAYER_WALLET_JSON_PATH, and CONCORDIUM_SPONSOR_WALLET_JSON_PATH. Owner must not default to the payer.",
    );
  }

  if (ownerWalletJson || payerWalletJson || sponsorWalletJson) {
    if (!ownerWalletJson || !payerWalletJson || !sponsorWalletJson) {
      throw new Error(
        "When validating real wallet exports, provide all 3 distinct Testnet accounts: CONCORDIUM_OWNER_WALLET_JSON_PATH, CONCORDIUM_PAYER_WALLET_JSON_PATH, and CONCORDIUM_SPONSOR_WALLET_JSON_PATH.",
      );
    }
    return {
      mode: "user-provided-wallets",
      ownerWalletJson,
      payerWalletJson,
      sponsorWalletJson,
    };
  }

  return { mode: "ephemeral-mock-wallets" };
}

async function main() {
  const inputs = loadWalletInputs();
  console.log("=== Aegis402 Offline Concordium Testnet Preflight Validator ===");
  console.log(`Mode: ${inputs.mode}`);

  const report = await runOfflineTestnetPreflight({
    ownerWalletJson: inputs.ownerWalletJson,
    payerWalletJson: inputs.payerWalletJson,
    sponsorWalletJson: inputs.sponsorWalletJson,
  });

  console.log(JSON.stringify(report, null, 2));

  if (!report.ok) {
    console.error(`\n[PREFLIGHT FAILED] ${report.errors.length} issue(s) detected.`);
    process.exit(1);
  }

  console.log(
    "\n[PREFLIGHT PASS] All 3 wallet exports, x402 Rule 4/9 topology, CIS-8004 <12802,0> Update signing, dual CIS-8 proofs, ZKP sanctions/age gate, and sponsored CCD + USDR PLT settlements verified cleanly.",
  );
}

main().catch((err) => {
  console.error("Preflight error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
