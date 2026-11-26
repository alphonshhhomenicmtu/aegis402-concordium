#!/usr/bin/env tsx
/**
 * Aegis402 — Turnkey Concordium Testnet Live Minting & @x402/concordium Settlement Demo
 *
 * Usage:
 *   CONCORDIUM_WALLET_JSON_PATH=/path/to/testnet-wallet.export npm run demo:live-testnet
 *   npm run demo:live-testnet -- --dry-run
 *
 * Security:
 *   - NEVER hardcodes, logs, or persists private keys, seed phrases, or raw wallet JSON.
 *   - Outputs only public account addresses, transaction hashes, and CCDExplorer URLs.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  AccountAddress,
  AccountTransactionType,
  buildAccountSigner,
  CcdAmount,
  ContractAddress,
  Energy,
  parseWallet,
  ReceiveName,
  SequenceNumber,
  serializeUpdateContractParameters,
  signTransaction,
  TransactionExpiry,
} from "@concordium/web-sdk";
import { getExplorerTxUrl } from "@x402/concordium";
import {
  Aegis402FirewallEngine,
  buildLocalCis8CanonicalBytesHex,
  buildSponsoredCcdPaymentPayload,
  CONCORDIUM_NETWORKS,
  ConcordiumChainClient,
  ConcordiumRegistryClient,
  createEvmAgentIdentity,
  createMatchedTrustedAgentScenario,
  makeTestnetFixtureAddress,
  signCis8WithEvmKey,
  validateConcordiumWalletExport,
  validateThreeAccountTopology,
} from "../packages/core/src/index.js";

interface ParsedConcordiumWallet {
  address: string;
  signKeyHex: string;
  walletExport: ReturnType<typeof parseWallet>;
}

async function parseValidatedWalletRaw(raw: string, label: string): Promise<ParsedConcordiumWallet> {
  const checked = await validateConcordiumWalletExport(raw, "testnet");
  if (!checked.summary.valid || !checked.internal) {
    throw new Error(`Wallet preflight failed (${label}): ${checked.summary.error ?? "invalid schema"}`);
  }
  return {
    address: checked.internal.address,
    signKeyHex: checked.internal.signKeyHex,
    walletExport: checked.internal.walletExport,
  };
}

async function loadWalletFromEnv(envVarName: string): Promise<ParsedConcordiumWallet> {
  const filePath = process.env[envVarName]?.trim();
  if (!filePath) {
    throw new Error(
      `Missing ${envVarName}. Export your Concordium Testnet wallet JSON and pass ${envVarName}=/path/to/wallet.export`,
    );
  }
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Wallet file not found at ${resolved} (from ${envVarName})`);
  }
  const raw = fs.readFileSync(resolved, "utf8");
  return parseValidatedWalletRaw(raw, envVarName);
}

async function loadThreeTestnetWallets(): Promise<{
  ownerWallet: ParsedConcordiumWallet;
  payerWallet: ParsedConcordiumWallet;
  sponsorWallet: ParsedConcordiumWallet;
}> {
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
        "CONCORDIUM_ACCOUNTS_BUNDLE_PATH must contain { owner, payer, sponsor } wallet export JSON objects.",
      );
    }
    const [ownerWallet, payerWallet, sponsorWallet] = await Promise.all([
      parseValidatedWalletRaw(
        typeof parsed.owner === "string" ? parsed.owner : JSON.stringify(parsed.owner),
        "bundle.owner",
      ),
      parseValidatedWalletRaw(
        typeof parsed.payer === "string" ? parsed.payer : JSON.stringify(parsed.payer),
        "bundle.payer",
      ),
      parseValidatedWalletRaw(
        typeof parsed.sponsor === "string" ? parsed.sponsor : JSON.stringify(parsed.sponsor),
        "bundle.sponsor",
      ),
    ]);
    return { ownerWallet, payerWallet, sponsorWallet };
  }

  const payerEnv = process.env.CONCORDIUM_PAYER_WALLET_JSON_PATH
    ? "CONCORDIUM_PAYER_WALLET_JSON_PATH"
    : "CONCORDIUM_WALLET_JSON_PATH";
  const payerWallet = await loadWalletFromEnv(payerEnv);
  const ownerWallet = process.env.CONCORDIUM_OWNER_WALLET_JSON_PATH
    ? await loadWalletFromEnv("CONCORDIUM_OWNER_WALLET_JSON_PATH")
    : payerWallet;
  if (!process.env.CONCORDIUM_SPONSOR_WALLET_JSON_PATH) {
    throw new Error(
      "Missing CONCORDIUM_SPONSOR_WALLET_JSON_PATH (or CONCORDIUM_ACCOUNTS_BUNDLE_PATH). @x402/concordium Rule 9 requires sponsor account != payer account.",
    );
  }
  const sponsorWallet = await loadWalletFromEnv("CONCORDIUM_SPONSOR_WALLET_JSON_PATH");
  return { ownerWallet, payerWallet, sponsorWallet };
}

async function main() {
  const isDryRun = process.argv.includes("--dry-run");
  const netCfg = CONCORDIUM_NETWORKS.testnet;
  const chainClient = new ConcordiumChainClient("testnet");
  const registryClient = new ConcordiumRegistryClient({ defaultNetwork: "testnet" });
  const grpc = chainClient.getGrpcClient();

  console.log("=== Aegis402 Concordium Testnet Live Demo ===");
  console.log(`Network: ${netCfg.name} (${netCfg.caip2})`);
  console.log(`gRPC:    ${netCfg.grpcHost}:${netCfg.grpcPort}`);

  const snapshot = await chainClient.queryLiveChainSnapshot();
  console.log(
    `Live Consensus: Best=#${snapshot.bestBlockHeight}, Finalized=#${snapshot.lastFinalizedBlockHeight}`,
  );
  console.log(
    `Contracts: CIS-8004 <${snapshot.cis8004Contract.index},${snapshot.cis8004Contract.subindex}> (${snapshot.cis8004Contract.name}), CIS-8 <${snapshot.cis8Contract.index},${snapshot.cis8Contract.subindex}> (${snapshot.cis8Contract.name})`,
  );

  if (isDryRun) {
    console.log("\n[--dry-run] Validating offline x402 + ZKP + live Testnet read-only pipeline...");
    const liveBadge = await registryClient.verifyAgentBadge({
      tokenAddress: "JyP9YMpZiLonUUpnUG9Xc",
      network: "testnet",
    });
    const scenario = await createMatchedTrustedAgentScenario("evm");
    const dryEngine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: scenario.payToAcct,
      offlineFacilitatorSigner: scenario.offlineFacilitatorSigner,
    });
    const challenge = dryEngine.zkpGate.issueChallenge({ minAge: 18 });
    const zkp = dryEngine.zkpGate.buildDeterministicFixturePresentation({
      policy: challenge,
      holderAccount: scenario.ownerAcct,
      provesMinAge: 18,
    });
    const canon = buildLocalCis8CanonicalBytesHex({
      concordiumAccount: scenario.ownerAcct,
      namespace: "eip155:1",
      keyType: "secp256k1-uncompressed",
      publicKeyHex: scenario.evmId.publicKeyUncompressedHex,
    });
    const intentProof = await signCis8WithEvmKey({
      privateKeyHex: scenario.evmId.privateKeyHex,
      concordiumAccount: scenario.ownerAcct,
      canonicalBytesHex: canon,
    });
    const payload = await buildSponsoredCcdPaymentPayload({
      senderAddress: scenario.payerAcct.accountAddress,
      senderPrivateKeyHex: scenario.payerAcct.privateKeyHex,
      senderNonce: scenario.payerAcct.nonce,
      payTo: scenario.payToAcct,
      feePayer: scenario.sponsorAcct.accountAddress,
      amountMicroCcd: dryEngine.priceMicroCcd,
      network: dryEngine.networkCaip2,
    });
    const decision = await dryEngine.evaluateProtectedRequest({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: scenario.tokenAddress,
      intentProof,
      intentSummary: "Dry-run EVM agent x402 call",
      zkpPresentation: zkp,
      paymentPayload: payload,
      customRecord: scenario.validRecord,
      customCardRawText: scenario.cardRawText,
    });
    console.log(
      `Dry-run Result: HTTP ${decision.httpStatus} (${decision.reasonCode}) | Live #1517 valid=${liveBadge.badgeValid}`,
    );
    return;
  }

  // Load & preflight Concordium Testnet wallets without ever logging secret key material
  const { ownerWallet, payerWallet, sponsorWallet } = await loadThreeTestnetWallets();
  const defaultPayTo =
    ownerWallet.address !== payerWallet.address && ownerWallet.address !== sponsorWallet.address
      ? ownerWallet.address
      : makeTestnetFixtureAddress(77);
  const payToAddress = process.env.AEGIS_RECIPIENT_ACCOUNT?.trim() || defaultPayTo;

  const [ownerAcctInfo, payerAcctInfo, sponsorAcctInfo] = await Promise.all([
    chainClient.inspectAccount(ownerWallet.address),
    chainClient.inspectAccount(payerWallet.address),
    chainClient.inspectAccount(sponsorWallet.address),
  ]);
  console.log(
    `\nOwner Account:   ${ownerWallet.address} | Balance: ${(Number(ownerAcctInfo.amountMicroCcd) / 1_000_000).toFixed(4)} CCD | Next Nonce: ${ownerAcctInfo.nextNonce}`,
  );
  console.log(
    `Payer Account:   ${payerWallet.address} | Balance: ${(Number(payerAcctInfo.amountMicroCcd) / 1_000_000).toFixed(4)} CCD | Next Nonce: ${payerAcctInfo.nextNonce}`,
  );
  console.log(
    `Sponsor Account: ${sponsorWallet.address} | Balance: ${(Number(sponsorAcctInfo.amountMicroCcd) / 1_000_000).toFixed(4)} CCD | Next Nonce: ${sponsorAcctInfo.nextNonce}`,
  );

  const topo = validateThreeAccountTopology({
    ownerAddress: ownerWallet.address,
    payerAddress: payerWallet.address,
    sponsorAddress: sponsorWallet.address,
    payToAddress,
    ownerBalanceMicroCcd: process.env.AEGIS_SKIP_MINT === "1" ? undefined : BigInt(ownerAcctInfo.amountMicroCcd),
    payerBalanceMicroCcd: BigInt(payerAcctInfo.amountMicroCcd),
    sponsorBalanceMicroCcd: BigInt(sponsorAcctInfo.amountMicroCcd),
    requiredPriceMicroCcd: 10_000n,
  });
  if (!topo.valid) {
    throw new Error(`Preflight account topology/balance validation failed:\n- ${topo.issues.join("\n- ")}`);
  }

  const agentCardUri =
    process.env.AEGIS_AGENT_URI ?? "http://127.0.0.1:4040/.well-known/agent-card.json";
  const agentCardPayload = {
    name: "Aegis402 Live Testnet Agent",
    description: "Concordium Trusted Agents Hackathon live CIS-8004 + CIS-8 + x402 agent",
    url: agentCardUri,
    version: "1.0.0",
    x402Support: true,
    active: true,
  };
  const cardRawText = JSON.stringify(agentCardPayload, null, 2);
  const metadataHashHex = crypto.createHash("sha256").update(cardRawText, "utf8").digest("hex");

  let cis8004TxHash: string | null = null;
  let cis8TxHash: string | null = null;

  // Step 1: Register on CIS-8004 <12802,0> (unless AEGIS_SKIP_MINT=1)
  if (process.env.AEGIS_SKIP_MINT !== "1") {
    console.log("\n[Step 1/3] Submitting live CIS-8004 <12802,0> registration...");
    const contractAddr = ContractAddress.create(
      BigInt(netCfg.cis8004Contract.index),
      BigInt(netCfg.cis8004Contract.subindex),
    );
    const instanceInfo = await grpc.getInstanceInfo(contractAddr);
    const schema = await grpc.getEmbeddedSchema(instanceInfo.sourceModule);
    const contractName = instanceInfo.name.value.replace(/^init_/, "");
    const paramBytes = serializeUpdateContractParameters(
      contractName as never,
      "register" as never,
      {
        agent_uri: agentCardUri,
        metadata_hash: metadataHashHex,
      },
      schema,
    );
    const nextNonce = await grpc.getNextAccountNonce(AccountAddress.fromBase58(ownerWallet.address));
    const tx = {
      type: AccountTransactionType.Update as const,
      header: {
        sender: AccountAddress.fromBase58(ownerWallet.address),
        nonce: nextNonce.nonce,
        expiry: TransactionExpiry.futureMinutes(10),
      },
      payload: {
        amount: CcdAmount.zero(),
        address: contractAddr,
        receiveName: ReceiveName.fromString(`${contractName}.register`),
        maxContractExecutionEnergy: Energy.create(30_000n),
        message: paramBytes,
      },
    };
    const signer = buildAccountSigner(ownerWallet.walletExport);
    const sig = await signTransaction(tx, signer);
    const hash = await grpc.sendAccountTransaction(tx, sig);
    cis8004TxHash = hash.toString();
    console.log(`CIS-8004 Register Tx Submitted: ${cis8004TxHash}`);
    console.log(`Explorer: ${getExplorerTxUrl(netCfg.caip2 as never, cis8004TxHash)}`);
    await grpc.waitForTransactionFinalization(hash);
    console.log("CIS-8004 Registration Finalized on ConcordiumBFT!");
  } else {
    console.log("\n[Step 1/3] Skipping CIS-8004 mint (AEGIS_SKIP_MINT=1).");
  }

  // Step 2: Generate EVM key + sign CIS-8 canonical bytes (and optionally bind on <12801,0>)
  console.log("\n[Step 2/3] Generating ephemeral EVM secp256k1 key & signing CIS-8 proof...");
  const evmIdentity = createEvmAgentIdentity();
  const canonical = await registryClient.buildCis8CanonicalBytes({
    concordiumAccount: ownerWallet.address,
    externalNamespace: "eip155:1",
    externalKeyType: "secp256k1-uncompressed",
    externalPublicKeyHex: evmIdentity.publicKeyUncompressedHex,
    proofScheme: "ethereum-personal-sign",
    network: "testnet",
  });
  const cis8Proof = await signCis8WithEvmKey({
    privateKeyHex: evmIdentity.privateKeyHex,
    concordiumAccount: ownerWallet.address,
    canonicalBytesHex: canonical.bytes_hex,
  });
  console.log(`EVM Agent Address: ${cis8Proof.address} (bound to ${ownerWallet.address})`);

  // Step 3: Live @x402/concordium settlement on Concordium Testnet
  console.log("\n[Step 3/3] Executing live @x402/concordium settlement on Concordium Testnet...");

  const liveEngine = new Aegis402FirewallEngine({
    network: "testnet",
    payToAddress,
    priceMicroCcd: "10000", // 0.01 CCD
    liveFacilitator: {
      address: sponsorWallet.address,
      privateKeyHex: sponsorWallet.signKeyHex,
    },
  });

  const liveNonce = await grpc.getNextAccountNonce(AccountAddress.fromBase58(payerWallet.address));
  const paymentPayload = await buildSponsoredCcdPaymentPayload({
    senderAddress: payerWallet.address,
    senderPrivateKeyHex: payerWallet.signKeyHex,
    senderNonce: liveNonce.nonce.value,
    payTo: payToAddress,
    feePayer: sponsorWallet.address,
    amountMicroCcd: liveEngine.priceMicroCcd,
    network: liveEngine.networkCaip2,
  });

  const requirements = {
    scheme: "exact" as const,
    network: liveEngine.networkCaip2,
    asset: "CCD",
    amount: liveEngine.priceMicroCcd,
    payTo: payToAddress,
    maxTimeoutSeconds: 600,
    extra: {
      sponsored: true,
      feePayer: sponsorWallet.address,
    },
  };

  const verifyResult = await liveEngine.facilitatorScheme.verify(paymentPayload, requirements);
  if (!verifyResult.isValid) {
    throw new Error(`x402 facilitator verify failed: ${verifyResult.invalidReason}`);
  }
  const settleResult = await liveEngine.facilitatorScheme.settle(paymentPayload, requirements);
  if (!settleResult.success) {
    throw new Error(`x402 facilitator settle failed: ${settleResult.errorReason}`);
  }

  const x402ExplorerUrl = getExplorerTxUrl(netCfg.caip2 as never, settleResult.transaction);
  console.log(`Live x402 BFT Settlement Tx: ${settleResult.transaction}`);
  console.log(`CCDExplorer Proof: ${x402ExplorerUrl}`);

  const receiptPath = path.resolve(import.meta.dirname, "..", "docs", "live-testnet-receipt.json");
  const sanitizedReceipt = {
    timestampUtc: new Date().toISOString(),
    network: netCfg.caip2,
    ownerAccount: ownerWallet.address,
    payerAccount: payerWallet.address,
    sponsorAccount: sponsorWallet.address,
    payToAccount: payToAddress,
    evmAgentAddress: cis8Proof.address,
    cis8004TxHash,
    cis8004ExplorerUrl: cis8004TxHash ? getExplorerTxUrl(netCfg.caip2 as never, cis8004TxHash) : null,
    cis8TxHash,
    x402TxHash: settleResult.transaction,
    x402ExplorerUrl,
    amountMicroCcd: liveEngine.priceMicroCcd,
    mode: "live-testnet-bft",
  };
  fs.writeFileSync(receiptPath, JSON.stringify(sanitizedReceipt, null, 2), "utf8");
  console.log(`\nSaved sanitized receipt to ${receiptPath}`);
}

main().catch((err) => {
  console.error("Live Testnet demo error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
