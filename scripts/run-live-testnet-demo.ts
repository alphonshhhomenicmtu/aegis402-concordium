#!/usr/bin/env tsx
/**
 * Aegis402 — Turnkey Concordium Testnet Live Minting & @x402/concordium Settlement Demo
 *
 * Read-only (no account transaction):
 *   npm run demo:live-testnet -- --dry-run
 *
 * One Testnet transaction, CIS-8004 register only (skips the x402 settle):
 *   CONCORDIUM_OWNER_WALLET_JSON_PATH=/path/owner.export \
 *   CONCORDIUM_PAYER_WALLET_JSON_PATH=/path/payer.export \
 *   CONCORDIUM_SPONSOR_WALLET_JSON_PATH=/path/sponsor.export \
 *   npm run demo:live-testnet -- --register-only
 *   `--single-tx` is the same flag.
 *
 * Register plus sponsored 0.01 CCD settlement (two transactions):
 *   the same three paths, then `npm run demo:live-testnet`
 *
 * Owner, payer, and sponsor are all required. Owner never falls back to the
 * payer. CONCORDIUM_WALLET_JSON_PATH alone is rejected.
 * Alternative: CONCORDIUM_ACCOUNTS_BUNDLE_PATH pointing at
 * `{ owner, payer, sponsor }` export JSON.
 *
 * Default AEGIS_AGENT_URI is the public GitHub Pages card URL
 * https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json
 * Host that exact card before a real mint. AEGIS_SKIP_MINT=1 skips register
 * and cannot be combined with --register-only.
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
  Parameter,
  parseWallet,
  ReceiveName,
  signTransaction,
  TransactionExpiry,
} from "@concordium/web-sdk";
import { getExplorerTxUrl } from "@x402/concordium";
import {
  Aegis402FirewallEngine,
  assertLiveDemoFlags,
  buildCis8004RegisterParameterJson,
  buildLiveAgentCardText,
  buildLocalCis8CanonicalBytesHex,
  buildSponsoredCcdPaymentPayload,
  CIS8004_REGISTER_CONTRACT_NAME,
  CIS8004_REGISTER_ENERGY,
  CIS8004_REGISTER_ENTRYPOINT,
  CIS8004_REGISTER_RECEIVE_NAME,
  CONCORDIUM_NETWORKS,
  ConcordiumChainClient,
  ConcordiumRegistryClient,
  contractNameFromInstanceInit,
  createEvmAgentIdentity,
  createMatchedTrustedAgentScenario,
  DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE,
  embeddedSchemaBytes,
  liveDemoBroadcastPlan,
  makeTestnetFixtureAddress,
  parseLiveDemoArgv,
  resolveAgentCardUri,
  resolveLiveWalletEnv,
  serializeCis8004RegisterParameter,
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

async function loadWalletFromEnvPath(filePath: string, label: string): Promise<ParsedConcordiumWallet> {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Wallet file not found at ${resolved} (from ${label})`);
  }
  const raw = fs.readFileSync(resolved, "utf8");
  return parseValidatedWalletRaw(raw, label);
}

async function buildRegisterParameterHex(
  grpc: ReturnType<ConcordiumChainClient["getGrpcClient"]>,
  agentUri: string,
  metadataHashHex: string,
): Promise<string> {
  const contractAddr = ContractAddress.create(
    BigInt(CONCORDIUM_NETWORKS.testnet.cis8004Contract.index),
    BigInt(CONCORDIUM_NETWORKS.testnet.cis8004Contract.subindex),
  );
  const instanceInfo = await grpc.getInstanceInfo(contractAddr);
  contractNameFromInstanceInit(instanceInfo.name.value);
  const schema = embeddedSchemaBytes(await grpc.getEmbeddedSchema(instanceInfo.sourceModule));
  const parameter = buildCis8004RegisterParameterJson({
    agentUri,
    metadataHashHex,
  });
  return serializeCis8004RegisterParameter(schema, parameter);
}

async function loadThreeTestnetWallets(): Promise<{
  ownerWallet: ParsedConcordiumWallet;
  payerWallet: ParsedConcordiumWallet;
  sponsorWallet: ParsedConcordiumWallet;
  agentUri: string;
}> {
  const plan = resolveLiveWalletEnv(process.env);
  if (plan.mode === "bundle") {
    const resolved = path.resolve(plan.bundlePath!);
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
    return { ownerWallet, payerWallet, sponsorWallet, agentUri: plan.agentUri };
  }

  const [ownerWallet, payerWallet, sponsorWallet] = await Promise.all([
    loadWalletFromEnvPath(plan.ownerPath!, "CONCORDIUM_OWNER_WALLET_JSON_PATH"),
    loadWalletFromEnvPath(plan.payerPath!, "CONCORDIUM_PAYER_WALLET_JSON_PATH"),
    loadWalletFromEnvPath(plan.sponsorPath!, "CONCORDIUM_SPONSOR_WALLET_JSON_PATH"),
  ]);
  return { ownerWallet, payerWallet, sponsorWallet, agentUri: plan.agentUri };
}

async function main() {
  const cli = parseLiveDemoArgv(process.argv.slice(2));
  assertLiveDemoFlags(cli, process.env);
  const broadcastPlan = liveDemoBroadcastPlan(cli);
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

  if (cli.dryRun) {
    console.log("\n[--dry-run] Validating offline x402 + ZKP + live Testnet read-only pipeline...");
    const liveBadge = await registryClient.discoverLiveValidBadge({
      network: "testnet",
      preferredTokenAddresses: [DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE],
      requireCis8: true,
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
      requestIntent: await scenario.signIntentFor(dryEngine, {
        challengeId: zkp.challengeId,
        intentSummary: "Dry-run EVM agent x402 call",
      }),
      zkpPresentation: zkp,
      paymentPayload: payload,
      customRecord: scenario.validRecord,
      customCardRawText: scenario.cardRawText,
    });
    const agentUri = resolveAgentCardUri(process.env);
    const dryCard = buildLiveAgentCardText(agentUri);
    const dryHash = crypto.createHash("sha256").update(dryCard, "utf8").digest("hex");
    const dryRegisterHex = await buildRegisterParameterHex(grpc, agentUri, dryHash);
    console.log(
      `Register schema OK: ${CIS8004_REGISTER_RECEIVE_NAME} ${dryRegisterHex.length / 2} bytes, not broadcast. Agent URI ${agentUri}`,
    );
    console.log(
      `Dry-run Result: HTTP ${decision.httpStatus} (${decision.reasonCode}) | Live sample #${liveBadge.tokenId ?? "?"} (${liveBadge.tokenAddress}) valid=${liveBadge.badgeValid} | plan=${broadcastPlan}`,
    );
    return;
  }

  // Load & preflight Concordium Testnet wallets without ever logging secret key material
  const { ownerWallet, payerWallet, sponsorWallet, agentUri } = await loadThreeTestnetWallets();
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

  const agentCardUri = agentUri;
  const cardRawText = buildLiveAgentCardText(agentCardUri);
  const metadataHashHex = crypto.createHash("sha256").update(cardRawText, "utf8").digest("hex");

  let cis8004TxHash: string | null = null;
  let cis8TxHash: string | null = null;

  // Step 1: Register on CIS-8004 <12802,0> (unless AEGIS_SKIP_MINT=1)
  if (process.env.AEGIS_SKIP_MINT !== "1") {
    console.log(`\n[Step 1/3] Submitting live ${CIS8004_REGISTER_RECEIVE_NAME} on <12802,0>...`);
    const contractAddr = ContractAddress.create(
      BigInt(netCfg.cis8004Contract.index),
      BigInt(netCfg.cis8004Contract.subindex),
    );
    const registerHex = await buildRegisterParameterHex(grpc, agentCardUri, metadataHashHex);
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
        receiveName: ReceiveName.fromString(CIS8004_REGISTER_RECEIVE_NAME),
        maxContractExecutionEnergy: Energy.create(BigInt(CIS8004_REGISTER_ENERGY)),
        message: Parameter.fromHexString(registerHex),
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
  console.log(`EVM Agent Address: ${cis8Proof.address} (local proof only; no CIS-8 transaction is sent)`);

  if (broadcastPlan === "register") {
    const receiptPath = path.resolve(import.meta.dirname, "..", "docs", "live-testnet-receipt.json");
    const registerOnlyReceipt = {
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
      x402TxHash: null,
      x402ExplorerUrl: null,
      amountMicroCcd: "0",
      mode: "register-only",
    };
    fs.writeFileSync(receiptPath, JSON.stringify(registerOnlyReceipt, null, 2), "utf8");
    console.log(`\n[--register-only] One CIS-8004 register transaction. No x402 settle. Receipt ${receiptPath}`);
    return;
  }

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
    maxTimeoutSeconds: 120,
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
