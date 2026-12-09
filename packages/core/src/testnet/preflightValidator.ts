import crypto from "node:crypto";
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
  SequenceNumber,
  signTransaction,
  TransactionExpiry,
} from "@concordium/web-sdk";
import { getExplorerTxUrl } from "@x402/concordium";
import { verifyArticle12RecordIntegrity } from "../audit/article12.js";
import { signRequestIntentWithEvmKey } from "../x402/requestIntent.js";
import { CONCORDIUM_BADGE_EXTENSION_URI, CONCORDIUM_NETWORKS } from "../constants.js";
import {
  buildLocalCis8CanonicalBytesHex,
  createEvmAgentIdentity,
  createSolanaAgentIdentity,
  signCis8WithEvmKey,
  signCis8WithSolanaKey,
  verifyCis8ProofLocally,
} from "../crypto/crossChainKeys.js";
import {
  buildCis8004RegisterParameterJson,
  CIS8004_REGISTER_RECEIVE_NAME,
  DEFAULT_PUBLIC_AGENT_CARD_URI,
  serializeCis8004RegisterParameter,
} from "../registry/cis8004Register.js";
import { cis8004TestnetSchemaBytes } from "../registry/cis8004TestnetSchema.js";
import type { RawAgentRecord } from "../registry/mcpClient.js";
import {
  Aegis402FirewallEngine,
  buildSponsoredCcdPaymentPayload,
  buildSponsoredPltPaymentPayload,
  createInMemoryEd25519ConcordiumAccount,
  createOfflineFacilitatorSigner,
  type InMemoryConcordiumKeyAccount,
} from "../x402/sponsoredGateway.js";
import { DEFAULT_SANCTIONED_JURISDICTIONS } from "../zkp/verifyAccess.js";

export interface ValidatedWalletSummary {
  valid: boolean;
  address?: string;
  environment?: string;
  type?: string;
  threshold?: number;
  publicKeyHex?: string;
  error?: string;
}

export interface WalletInternalParsed {
  address: string;
  environment: string;
  signKeyHex: string;
  verifyKeyHex: string;
  walletExport: ReturnType<typeof parseWallet>;
}

/**
 * Generates an ephemeral, schema-exact Concordium Browser Wallet `.export` JSON string
 * for deterministic offline preflight tests (0 real user keys).
 */
export function createMockBrowserWalletExportJson(params: {
  account: InMemoryConcordiumKeyAccount;
  environment?: "testnet" | "mainnet";
  threshold?: number;
}): string {
  const threshold = params.threshold ?? 1;
  return JSON.stringify(
    {
      type: "concordium-browser-wallet-account",
      v: 0,
      environment: params.environment ?? "testnet",
      value: {
        address: params.account.accountAddress,
        credentials: {
          "0": `cred_${params.account.publicKeyHex.slice(0, 32)}`,
        },
        accountKeys: {
          threshold,
          keys: {
            "0": {
              threshold,
              keys: {
                "0": {
                  signKey: params.account.privateKeyHex,
                  verifyKey: params.account.publicKeyHex,
                },
              },
            },
          },
        },
      },
    },
    null,
    2,
  );
}

/**
 * Validates a Concordium Browser Wallet `.export` JSON string against `@concordium/web-sdk`
 * `parseWallet`, Base58Check address format, testnet environment guard, single-sig threshold,
 * and live Ed25519 sign/verify round-trip — NEVER exposing secret key material in outputs.
 */
export async function validateConcordiumWalletExport(
  rawJson: string,
  expectedEnvironment: "testnet" | "mainnet" = "testnet",
): Promise<{ summary: ValidatedWalletSummary; internal?: WalletInternalParsed }> {
  if (typeof rawJson !== "string" || rawJson.trim().length === 0) {
    return {
      summary: { valid: false, error: "Wallet JSON string is empty." },
    };
  }

  let parsedRaw: {
    type?: string;
    v?: number;
    environment?: string;
    value?: {
      address?: string;
      accountKeys?: {
        threshold?: number;
        keys?: Record<
          string,
          {
            threshold?: number;
            keys?: Record<string, { signKey?: string; verifyKey?: string }>;
          }
        >;
      };
    };
  };
  try {
    parsedRaw = JSON.parse(rawJson) as typeof parsedRaw;
  } catch {
    return {
      summary: { valid: false, error: "Wallet file is not valid JSON." },
    };
  }

  let walletExport: ReturnType<typeof parseWallet>;
  try {
    walletExport = parseWallet(rawJson);
  } catch (err) {
    return {
      summary: {
        valid: false,
        error: `parseWallet schema validation failed: ${err instanceof Error ? err.message : "invalid schema"}`,
      },
    };
  }

  const env = String(parsedRaw.environment ?? "").toLowerCase();
  if (env !== expectedEnvironment) {
    return {
      summary: {
        valid: false,
        environment: parsedRaw.environment,
        error: `Wallet environment mismatch: expected '${expectedEnvironment}', got '${parsedRaw.environment ?? "missing"}'.`,
      },
    };
  }

  const address = walletExport.value.address;
  try {
    AccountAddress.fromBase58(address);
  } catch {
    return {
      summary: {
        valid: false,
        environment: env,
        error: `Invalid Concordium Base58Check account address '${address}'.`,
      },
    };
  }

  const acctThreshold = Number(parsedRaw.value?.accountKeys?.threshold ?? 1);
  const credThreshold = Number(parsedRaw.value?.accountKeys?.keys?.["0"]?.threshold ?? 1);
  if (acctThreshold !== 1 || credThreshold !== 1) {
    return {
      summary: {
        valid: false,
        address,
        environment: env,
        threshold: Math.max(acctThreshold, credThreshold),
        error: "Wallet account/credential signature threshold must be 1 for automated V1 sponsored signing.",
      },
    };
  }

  const key0 = parsedRaw.value?.accountKeys?.keys?.["0"]?.keys?.["0"];
  const signKeyHex = key0?.signKey ?? "";
  const verifyKeyHex = key0?.verifyKey ?? "";
  if (!/^[0-9a-f]{64}$/i.test(signKeyHex)) {
    return {
      summary: {
        valid: false,
        address,
        environment: env,
        error: "Wallet missing 32-byte hex Ed25519 signKey at accountKeys.keys[0].keys[0].",
      },
    };
  }
  if (verifyKeyHex && !/^[0-9a-f]{64}$/i.test(verifyKeyHex)) {
    return {
      summary: {
        valid: false,
        address,
        environment: env,
        error: "Wallet verifyKey at accountKeys.keys[0].keys[0] is not a valid 32-byte hex string.",
      },
    };
  }

  // Cryptographically verify that signKey signs cleanly and matches verifyKey (if present)
  try {
    const signer = buildAccountSigner(walletExport);
    const probeDigest = crypto.createHash("sha256").update("AEGIS402_WALLET_PREFLIGHT").digest();
    const probeArrayBuffer = Uint8Array.from(probeDigest).buffer;
    const sigMap = await signer.sign(probeArrayBuffer);
    const sigHex = sigMap[0]?.[0] ?? "";
    if (!/^[0-9a-f]{128}$/i.test(sigHex)) {
      throw new Error("Unexpected signature output format");
    }
    if (verifyKeyHex) {
      const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
      const pubKeyObj = crypto.createPublicKey({
        key: Buffer.concat([spkiPrefix, Buffer.from(verifyKeyHex, "hex")]),
        format: "der",
        type: "spki",
      });
      const ok = crypto.verify(null, probeDigest, pubKeyObj, Buffer.from(sigHex, "hex"));
      if (!ok) {
        return {
          summary: {
            valid: false,
            address,
            environment: env,
            error: "Cryptographic keypair mismatch: signKey does not match verifyKey.",
          },
        };
      }
    }
  } catch {
    return {
      summary: {
        valid: false,
        address,
        environment: env,
        error: "Failed Ed25519 signing self-test on wallet export.",
      },
    };
  }

  return {
    summary: {
      valid: true,
      address,
      environment: env,
      type: parsedRaw.type,
      threshold: 1,
      publicKeyHex: verifyKeyHex ? verifyKeyHex.toLowerCase() : undefined,
    },
    internal: {
      address,
      environment: env,
      signKeyHex,
      verifyKeyHex,
      walletExport,
    },
  };
}

export interface ThreeAccountTopologyCheck {
  valid: boolean;
  issues: string[];
}

/**
 * Validates x402 Rules 4 & 9 account separation and minimum Testnet CCD balances
 * across Owner (CIS-8004 minter / payTo), Payer (x402 sender), and Sponsor (gas feePayer).
 */
export function validateThreeAccountTopology(params: {
  ownerAddress: string;
  payerAddress: string;
  sponsorAddress: string;
  payToAddress?: string;
  ownerBalanceMicroCcd?: bigint;
  payerBalanceMicroCcd?: bigint;
  sponsorBalanceMicroCcd?: bigint;
  requiredPriceMicroCcd?: bigint;
}): ThreeAccountTopologyCheck {
  const issues: string[] = [];
  const payTo = params.payToAddress ?? params.ownerAddress;
  const minOwnerMicroCcd = 5_000_000n; // 5 CCD for contract updates
  const minSponsorMicroCcd = 2_000_000n; // 2 CCD for sponsoring V1 transfers
  const minPayerMicroCcd = params.requiredPriceMicroCcd ?? 100_000n;

  for (const [label, addr] of [
    ["ownerAddress", params.ownerAddress],
    ["payerAddress", params.payerAddress],
    ["sponsorAddress", params.sponsorAddress],
    ["payToAddress", payTo],
  ] as const) {
    try {
      AccountAddress.fromBase58(addr);
    } catch {
      issues.push(`Invalid Base58Check Concordium address for ${label}: '${addr}'`);
    }
  }

  if (params.payerAddress === params.sponsorAddress) {
    issues.push("x402 Rule 9 violation (sponsor_as_sender): payerAddress must differ from sponsorAddress.");
  }
  if (params.sponsorAddress === payTo) {
    issues.push("x402 Rule 9 violation (sponsor_as_recipient): sponsorAddress must differ from payToAddress.");
  }
  if (params.payerAddress === payTo) {
    issues.push("x402 Rule 4 violation (sender_as_recipient): payerAddress must differ from payToAddress.");
  }

  if (params.ownerBalanceMicroCcd !== undefined && params.ownerBalanceMicroCcd < minOwnerMicroCcd) {
    issues.push(
      `Owner balance (${params.ownerBalanceMicroCcd} microCCD) is below 5 CCD minimum for CIS-8004/CIS-8 minting.`,
    );
  }
  if (params.payerBalanceMicroCcd !== undefined && params.payerBalanceMicroCcd < minPayerMicroCcd) {
    issues.push(
      `Payer balance (${params.payerBalanceMicroCcd} microCCD) is below x402 payment requirement (${minPayerMicroCcd} microCCD).`,
    );
  }
  if (
    params.sponsorBalanceMicroCcd !== undefined &&
    params.sponsorBalanceMicroCcd < minSponsorMicroCcd
  ) {
    issues.push(
      `Sponsor balance (${params.sponsorBalanceMicroCcd} microCCD) is below 2 CCD minimum gas reserve.`,
    );
  }

  return {
    valid: issues.length === 0,
    issues,
  };
}

export interface OfflineTestnetPreflightReport {
  ok: boolean;
  networkCaip2: string;
  walletsValidated: {
    owner: ValidatedWalletSummary;
    payer: ValidatedWalletSummary;
    sponsor: ValidatedWalletSummary;
  };
  topology: ThreeAccountTopologyCheck;
  stages: {
    cis8004UpdateTxSigned: boolean;
    cis8004MockTxHash: string;
    cis8DualKeyProofsVerified: boolean;
    zkpSanctionsAndAgeVerified: boolean;
    x402CcdSettled: boolean;
    x402CcdTxHash: string;
    x402PltUsdrSettled: boolean;
    x402PltUsdrTxHash: string;
    article12AuditIntegrityOk: boolean;
  };
  explorerPreviewUrls: {
    cis8004RegisterUrl?: string;
    x402CcdUrl?: string;
    x402PltUsdrUrl?: string;
  };
  errors: string[];
}

/**
 * Deterministic offline preflight simulator executing the exact `run-live-testnet-demo.ts`
 * transaction construction, wallet `.export` parsing, CIS-8004 Update signing, dual CIS-8
 * EVM+Solana signing, ZKP policy gate, and `@x402/concordium` V1 sponsored CCD + USDR PLT
 * settlement against an in-memory mock Concordium gRPC state — zero live RPC calls or secrets logged.
 */
export async function runOfflineTestnetPreflight(opts?: {
  ownerWalletJson?: string;
  payerWalletJson?: string;
  sponsorWalletJson?: string;
}): Promise<OfflineTestnetPreflightReport> {
  const errors: string[] = [];
  const netCfg = CONCORDIUM_NETWORKS.testnet;

  const defaultOwnerAcct = createInMemoryEd25519ConcordiumAccount(31, 50_000_000n, 1n);
  const defaultPayerAcct = createInMemoryEd25519ConcordiumAccount(41, 25_000_000n, 1n, {
    USDR: 50_000_000n,
  });
  const defaultSponsorAcct = createInMemoryEd25519ConcordiumAccount(51, 100_000_000n, 1n);

  const ownerRaw =
    opts?.ownerWalletJson ??
    createMockBrowserWalletExportJson({ account: defaultOwnerAcct, environment: "testnet" });
  const payerRaw =
    opts?.payerWalletJson ??
    createMockBrowserWalletExportJson({ account: defaultPayerAcct, environment: "testnet" });
  const sponsorRaw =
    opts?.sponsorWalletJson ??
    createMockBrowserWalletExportJson({ account: defaultSponsorAcct, environment: "testnet" });

  const [ownerCheck, payerCheck, sponsorCheck] = await Promise.all([
    validateConcordiumWalletExport(ownerRaw, "testnet"),
    validateConcordiumWalletExport(payerRaw, "testnet"),
    validateConcordiumWalletExport(sponsorRaw, "testnet"),
  ]);

  for (const [role, res] of [
    ["owner", ownerCheck],
    ["payer", payerCheck],
    ["sponsor", sponsorCheck],
  ] as const) {
    if (!res.summary.valid) {
      errors.push(`${role} wallet invalid: ${res.summary.error ?? "unknown"}`);
    }
  }

  if (!ownerCheck.internal || !payerCheck.internal || !sponsorCheck.internal) {
    return {
      ok: false,
      networkCaip2: netCfg.caip2,
      walletsValidated: {
        owner: ownerCheck.summary,
        payer: payerCheck.summary,
        sponsor: sponsorCheck.summary,
      },
      topology: { valid: false, issues: errors },
      stages: {
        cis8004UpdateTxSigned: false,
        cis8004MockTxHash: "",
        cis8DualKeyProofsVerified: false,
        zkpSanctionsAndAgeVerified: false,
        x402CcdSettled: false,
        x402CcdTxHash: "",
        x402PltUsdrSettled: false,
        x402PltUsdrTxHash: "",
        article12AuditIntegrityOk: false,
      },
      explorerPreviewUrls: {},
      errors,
    };
  }

  const topology = validateThreeAccountTopology({
    ownerAddress: ownerCheck.internal.address,
    payerAddress: payerCheck.internal.address,
    sponsorAddress: sponsorCheck.internal.address,
    payToAddress: ownerCheck.internal.address,
    ownerBalanceMicroCcd: 50_000_000n,
    payerBalanceMicroCcd: 25_000_000n,
    sponsorBalanceMicroCcd: 100_000_000n,
    requiredPriceMicroCcd: 10_000n,
  });

  if (!topology.valid) {
    errors.push(...topology.issues);
  }

  // Stage 1: Offline CIS-8004 <12802,0> Contract Update transaction build & wallet signing
  const agentCardUri = DEFAULT_PUBLIC_AGENT_CARD_URI;
  const tokenAddress = "JyP9AEGIS402PreflightBadge";
  const cardObj = {
    name: "Aegis402 Preflight Verified Agent",
    description: "Concordium Trusted Agents Hackathon preflight-verified agent",
    url: agentCardUri,
    version: "1.0.0",
    x402Support: true,
    active: true,
    capabilities: {
      extensions: [
        {
          uri: CONCORDIUM_BADGE_EXTENSION_URI,
          params: {
            tokenAddress: `${netCfg.caip2}/cis-2:${tokenAddress}`,
            owner: { account: `${netCfg.caip2}:${ownerCheck.internal.address}` },
            agentWallet: `${netCfg.caip2}:${ownerCheck.internal.address}`,
            contracts: {
              cis8004: `${netCfg.caip2}:${netCfg.cis8004Contract.index}.${netCfg.cis8004Contract.subindex}`,
              cis8: `${netCfg.caip2}:${netCfg.cis8Contract.index}.${netCfg.cis8Contract.subindex}`,
            },
          },
        },
      ],
    },
  };
  const cardRawText = JSON.stringify(cardObj, null, 2);
  const metadataHashHex = crypto.createHash("sha256").update(cardRawText, "utf8").digest("hex");

  const contractAddr = ContractAddress.create(
    BigInt(netCfg.cis8004Contract.index),
    BigInt(netCfg.cis8004Contract.subindex),
  );
  // Same parameter shape the live script sends: schema `metadata_hash` bytes, not a hex string.
  const registerHex = serializeCis8004RegisterParameter(
    cis8004TestnetSchemaBytes(),
    buildCis8004RegisterParameterJson({
      agentUri: agentCardUri,
      metadataHashHex,
    }),
  );
  const updateTx = {
    type: AccountTransactionType.Update as const,
    header: {
      sender: AccountAddress.fromBase58(ownerCheck.internal.address),
      nonce: SequenceNumber.create(1n),
      expiry: TransactionExpiry.futureMinutes(10),
    },
    payload: {
      amount: CcdAmount.zero(),
      address: contractAddr,
      receiveName: ReceiveName.fromString(CIS8004_REGISTER_RECEIVE_NAME),
      maxContractExecutionEnergy: Energy.create(30_000n),
      message: Parameter.fromHexString(registerHex),
    },
  };
  const ownerSigner = buildAccountSigner(ownerCheck.internal.walletExport);
  const updateSig = await signTransaction(updateTx as never, ownerSigner);
  const ownerSigHex = updateSig[0]?.[0] ?? "";
  const cis8004UpdateTxSigned = /^[0-9a-f]{128}$/i.test(ownerSigHex);
  const cis8004MockTxHash = crypto
    .createHash("sha256")
    .update(`cis8004:${ownerCheck.internal.address}:${ownerSigHex}`)
    .digest("hex");
  if (!cis8004UpdateTxSigned) {
    errors.push("Failed signing CIS-8004 <12802,0> Update transaction with owner wallet.");
  }

  // Stage 2: Cross-chain EVM secp256k1 + Solana Ed25519 CIS-8 proofs
  const evmIdentity = createEvmAgentIdentity();
  const solIdentity = createSolanaAgentIdentity();
  const evmCanon = buildLocalCis8CanonicalBytesHex({
    concordiumAccount: ownerCheck.internal.address,
    namespace: "eip155:1",
    keyType: "secp256k1-uncompressed",
    publicKeyHex: evmIdentity.publicKeyUncompressedHex,
  });
  const solCanon = buildLocalCis8CanonicalBytesHex({
    concordiumAccount: ownerCheck.internal.address,
    namespace: "solana:mainnet",
    keyType: "ed25519",
    publicKeyHex: solIdentity.publicKeyHex,
  });
  const evmProof = await signCis8WithEvmKey({
    privateKeyHex: evmIdentity.privateKeyHex,
    concordiumAccount: ownerCheck.internal.address,
    canonicalBytesHex: evmCanon,
  });
  const solProof = signCis8WithSolanaKey({
    identity: solIdentity,
    concordiumAccount: ownerCheck.internal.address,
    canonicalBytesHex: solCanon,
  });
  const cis8DualKeyProofsVerified =
    (await verifyCis8ProofLocally(evmProof)) && (await verifyCis8ProofLocally(solProof));
  if (!cis8DualKeyProofsVerified) {
    errors.push("CIS-8 dual-chain (EVM + Solana) local signature verification failed.");
  }

  // Stage 3 & 4: Offline Mock-gRPC Facilitator for BOTH Sponsored CCD and Sponsored USDR PLT
  const payerMem: InMemoryConcordiumKeyAccount = {
    accountAddress: payerCheck.internal.address,
    privateKeyHex: payerCheck.internal.signKeyHex,
    publicKeyHex:
      payerCheck.internal.verifyKeyHex ||
      Buffer.from(
        crypto
          .createPublicKey(
            crypto.createPrivateKey({
              key: Buffer.concat([
                Buffer.from("302e020100300506032b657004220420", "hex"),
                Buffer.from(payerCheck.internal.signKeyHex, "hex"),
              ]),
              format: "der",
              type: "pkcs8",
            }),
          )
          .export({ format: "der", type: "spki" })
          .subarray(-32),
      ).toString("hex"),
    balanceMicroCcd: 25_000_000n,
    nonce: 1n,
    tokenBalances: { USDR: 50_000_000n },
  };

  const sponsorMem: InMemoryConcordiumKeyAccount = {
    accountAddress: sponsorCheck.internal.address,
    privateKeyHex: sponsorCheck.internal.signKeyHex,
    publicKeyHex:
      sponsorCheck.internal.verifyKeyHex ||
      Buffer.from(
        crypto
          .createPublicKey(
            crypto.createPrivateKey({
              key: Buffer.concat([
                Buffer.from("302e020100300506032b657004220420", "hex"),
                Buffer.from(sponsorCheck.internal.signKeyHex, "hex"),
              ]),
              format: "der",
              type: "pkcs8",
            }),
          )
          .export({ format: "der", type: "spki" })
          .subarray(-32),
      ).toString("hex"),
    balanceMicroCcd: 100_000_000n,
    nonce: 1n,
  };

  const { signer: mockFacilitatorSigner } = createOfflineFacilitatorSigner({
    sponsorAccount: sponsorMem,
    knownAccounts: [payerMem],
  });

  const validRecord: RawAgentRecord = {
    network: "testnet",
    token_address: tokenAddress,
    token_id: "9101",
    token_id_u64: 9101,
    owner_account: ownerCheck.internal.address,
    agent_uri: agentCardUri,
    metadata_hash_hex: metadataHashHex,
    external_reference: {
      contract_address: netCfg.cis8Contract,
      kind: "Cis8",
      key: evmProof.externalKey,
    },
    agent_wallet: ownerCheck.internal.address,
    status: "Active",
  };

  // Run 1: Native CCD sponsored settlement (10,000 microCCD = 0.01 CCD)
  const ccdEngine = new Aegis402FirewallEngine({
    network: "testnet",
    payToAddress: ownerCheck.internal.address,
    paymentAsset: "CCD",
    priceAtomic: "10000",
    enforceSanctionsDenylist: true,
    offlineFacilitatorSigner: mockFacilitatorSigner,
  });

  const zkpChallenge1 = ccdEngine.zkpGate.issueChallenge({
    minAge: 18,
    blockedJurisdictions: DEFAULT_SANCTIONED_JURISDICTIONS,
    bindingContext: {
      sessionId: "preflight-session-ccd",
      resourcePath: "/api/protected/alpha-signal",
      agentAddress: evmProof.address,
      expectedHolderAccount: ownerCheck.internal.address,
    },
  });
  const zkpPres1 = ccdEngine.zkpGate.buildDeterministicFixturePresentation({
    policy: zkpChallenge1,
    holderAccount: ownerCheck.internal.address,
    provesMinAge: 24,
    countryOfResidence: "CH",
    nationality: "CH",
    sessionId: "preflight-session-ccd",
    resourcePath: "/api/protected/alpha-signal",
    agentAddress: evmProof.address,
  });

  const ccdPayload = await buildSponsoredCcdPaymentPayload({
    senderAddress: payerMem.accountAddress,
    senderPrivateKeyHex: payerMem.privateKeyHex,
    senderNonce: payerMem.nonce,
    payTo: ownerCheck.internal.address,
    feePayer: sponsorMem.accountAddress,
    amountMicroCcd: "10000",
    network: ccdEngine.networkCaip2,
  });

  const ccdDecision = await ccdEngine.evaluateProtectedRequest({
    resourcePath: "/api/protected/alpha-signal",
    tokenAddress,
    intentProof: evmProof,
    intentSummary: "Offline preflight sponsored CCD settlement",
    requestIntent: await signRequestIntentWithEvmKey({
      privateKeyHex: evmIdentity.privateKeyHex,
      fields: await ccdEngine.buildRequestIntentFields({
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress,
        challengeId: zkpPres1.challengeId,
        ownerAccount: ownerCheck.internal.address,
        payerAccount: payerMem.accountAddress,
        intentSummary: "Offline preflight sponsored CCD settlement",
      }),
    }),
    sessionId: "preflight-session-ccd",
    zkpPresentation: zkpPres1,
    paymentPayload: ccdPayload,
    customRecord: validRecord,
    customCardRawText: cardRawText,
  });

  if (!ccdDecision.ok) {
    errors.push(`Sponsored CCD preflight failed: ${ccdDecision.reasonCode} (${ccdDecision.detail})`);
  }

  // Run 2: Concordium PLT (USDR) sponsored settlement (nonce auto-incremented to 2n!)
  const pltEngine = new Aegis402FirewallEngine({
    network: "testnet",
    payToAddress: ownerCheck.internal.address,
    paymentAsset: "USDR",
    priceAtomic: "250000", // 0.25 USDR
    enforceSanctionsDenylist: true,
    offlineFacilitatorSigner: mockFacilitatorSigner,
  });

  const zkpChallenge2 = pltEngine.zkpGate.issueChallenge({
    minAge: 21,
    blockedJurisdictions: DEFAULT_SANCTIONED_JURISDICTIONS,
    bindingContext: {
      sessionId: "preflight-session-plt",
      resourcePath: "/api/protected/alpha-signal",
      agentAddress: evmProof.address,
      expectedHolderAccount: ownerCheck.internal.address,
    },
  });
  const zkpPres2 = pltEngine.zkpGate.buildDeterministicFixturePresentation({
    policy: zkpChallenge2,
    holderAccount: ownerCheck.internal.address,
    provesMinAge: 25,
    countryOfResidence: "SG",
    nationality: "SG",
    sessionId: "preflight-session-plt",
    resourcePath: "/api/protected/alpha-signal",
    agentAddress: evmProof.address,
  });

  const pltPayload = await buildSponsoredPltPaymentPayload({
    senderAddress: payerMem.accountAddress,
    senderPrivateKeyHex: payerMem.privateKeyHex,
    senderNonce: payerMem.nonce, // 2n after Run 1 settlement
    payTo: ownerCheck.internal.address,
    feePayer: sponsorMem.accountAddress,
    tokenId: "USDR",
    amountAtomic: "250000",
    decimals: 6,
    network: pltEngine.networkCaip2,
  });

  const pltDecision = await pltEngine.evaluateProtectedRequest({
    resourcePath: "/api/protected/alpha-signal",
    tokenAddress,
    intentProof: evmProof,
    intentSummary: "Offline preflight sponsored USDR PLT settlement",
    requestIntent: await signRequestIntentWithEvmKey({
      privateKeyHex: evmIdentity.privateKeyHex,
      fields: await pltEngine.buildRequestIntentFields({
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress,
        challengeId: zkpPres2.challengeId,
        ownerAccount: ownerCheck.internal.address,
        payerAccount: payerMem.accountAddress,
        intentSummary: "Offline preflight sponsored USDR PLT settlement",
      }),
    }),
    sessionId: "preflight-session-plt",
    minAge: 21,
    zkpPresentation: zkpPres2,
    paymentPayload: pltPayload,
    customRecord: validRecord,
    customCardRawText: cardRawText,
  });

  if (!pltDecision.ok) {
    errors.push(`Sponsored USDR PLT preflight failed: ${pltDecision.reasonCode} (${pltDecision.detail})`);
  }

  const ccdTxHash = ccdDecision.paymentReceipt?.transactionHash ?? "";
  const pltTxHash = pltDecision.paymentReceipt?.transactionHash ?? "";
  const article12AuditIntegrityOk =
    verifyArticle12RecordIntegrity(ccdDecision.auditRecord) &&
    verifyArticle12RecordIntegrity(pltDecision.auditRecord);

  if (!article12AuditIntegrityOk) {
    errors.push("Article 12 SHA-256 audit seal integrity check failed.");
  }

  return {
    ok: errors.length === 0,
    networkCaip2: netCfg.caip2,
    walletsValidated: {
      owner: ownerCheck.summary,
      payer: payerCheck.summary,
      sponsor: sponsorCheck.summary,
    },
    topology,
    stages: {
      cis8004UpdateTxSigned,
      cis8004MockTxHash,
      cis8DualKeyProofsVerified,
      zkpSanctionsAndAgeVerified: ccdDecision.ok && pltDecision.ok,
      x402CcdSettled: Boolean(ccdDecision.paymentReceipt?.settled),
      x402CcdTxHash: ccdTxHash,
      x402PltUsdrSettled: Boolean(pltDecision.paymentReceipt?.settled),
      x402PltUsdrTxHash: pltTxHash,
      article12AuditIntegrityOk,
    },
    explorerPreviewUrls: {
      cis8004RegisterUrl: getExplorerTxUrl(netCfg.caip2 as never, cis8004MockTxHash),
      x402CcdUrl: ccdTxHash ? getExplorerTxUrl(netCfg.caip2 as never, ccdTxHash) : undefined,
      x402PltUsdrUrl: pltTxHash ? getExplorerTxUrl(netCfg.caip2 as never, pltTxHash) : undefined,
    },
    errors,
  };
}
