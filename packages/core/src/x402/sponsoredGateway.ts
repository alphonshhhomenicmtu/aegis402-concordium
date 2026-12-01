import crypto from "node:crypto";
import path from "node:path";
import {
  AccountAddress,
  buildBasicAccountSigner,
  Cbor,
  CborAccountAddress,
  CcdAmount,
  SequenceNumber,
  TokenAmount,
  TokenId,
  TokenOperationType,
  TransactionExpiry,
  type AccountInfo,
} from "@concordium/web-sdk";
import { Transaction } from "@concordium/web-sdk/transactions";
import {
  CONCORDIUM_TESTNET_CAIP2,
  getConcordiumGrpcUrl,
  getExplorerTxUrl,
  parseGrpcUrl,
  toConcordiumFacilitatorSigner,
  type FacilitatorConcordiumSigner,
  type SignableV1Transaction,
  type TransactionInfo,
} from "@x402/concordium";
import { ExactConcordiumScheme as ConcordiumFacilitatorScheme } from "@x402/concordium/exact/facilitator";
import { ExactConcordiumScheme as ConcordiumServerScheme } from "@x402/concordium/exact/server";
import type { Network, PaymentPayload, PaymentRequirements } from "@x402/core/types";
import {
  Article12AuditLedger,
  buildArticle12AuditRecord,
  type Article12AuditLedgerOptions,
} from "../audit/article12.js";
import {
  AEGIS_PAYMENT_WINDOW_SECONDS,
  CONCORDIUM_BADGE_EXTENSION_URI,
  CONCORDIUM_NETWORKS,
  type ConcordiumNetworkId,
} from "../constants.js";
import {
  buildLocalCis8CanonicalBytesHex,
  createEvmAgentIdentity,
  createSolanaAgentIdentity,
  encodeBase58,
  signCis8WithEvmKey,
  signCis8WithSolanaKey,
  verifyCis8ProofLocally,
} from "../crypto/crossChainKeys.js";
import { ConcordiumRegistryClient, type RawAgentRecord } from "../registry/mcpClient.js";
import { isDiskPersistencePath } from "../storage/atomicJsonStore.js";
import type {
  AegisErrorCode,
  Article12AuditRecord,
  Article12RequestIntentEvidence,
  BadgeVerificationReport,
  BreakerAttackId,
  BreakerScenarioResult,
  Cis8KeyBindingProof,
  ExternalChainKind,
  X402SponsoredPaymentReceipt,
  ZkpChallengeBinding,
  ZkpPresentationSubmission,
} from "../types.js";
import { ZkpVerifyAccessGate, type ZkpVerifyAccessGateOptions } from "../zkp/verifyAccess.js";
import {
  buildRequestIntentFields,
  REQUEST_INTENT_CLOCK_SKEW_SECONDS,
  REQUEST_INTENT_DOMAIN,
  REQUEST_INTENT_MAX_LIFETIME_SECONDS,
  REQUEST_INTENT_VERSION,
  RequestIntentNonceCache,
  signRequestIntentWithEvmKey,
  signRequestIntentWithSolanaKey,
  verifyRequestIntent,
  type RequestIntentFields,
  type RequestIntentNonceCacheOptions,
  type RequestIntentReasonCode,
  type SignedRequestIntent,
} from "./requestIntent.js";
import {
  AgentSpendCircuitBreaker,
  BoundedReplayCache,
  canonicalConcordiumAccount,
  decodePltTransferFromPayload,
  validatePaymentAuthorizationBindings,
  type ReplayCacheOptions,
  type VelocityCapConfig,
} from "./securityGuard.js";

function toJsonSafe(value: unknown): unknown {
  if (typeof value === "bigint") {
    if (value > BigInt(Number.MAX_SAFE_INTEGER) || value < BigInt(Number.MIN_SAFE_INTEGER)) {
      return value.toString();
    }
    return Number(value);
  }
  if (Array.isArray(value)) return value.map(toJsonSafe);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, toJsonSafe(v)]));
  }
  return value;
}

/**
 * Generates a syntactically valid Base58Check Concordium AccountAddress for isolated unit fixtures.
 */
export function makeTestnetFixtureAddress(seedByte: number): string {
  const bytes = Uint8Array.from(Array.from({ length: 32 }, (_, i) => (seedByte + i * 7) & 0xff));
  return AccountAddress.fromBuffer(bytes.buffer).address;
}

export interface InMemoryConcordiumKeyAccount {
  accountAddress: string;
  privateKeyHex: string;
  publicKeyHex: string;
  balanceMicroCcd: bigint;
  nonce: bigint;
  tokenBalances?: Record<string, bigint>;
}

export function createInMemoryEd25519ConcordiumAccount(
  seedByte: number,
  balanceMicroCcd = 50_000_000n,
  nonce = 1n,
  tokenBalances?: Record<string, bigint>,
): InMemoryConcordiumKeyAccount {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
  const publicKeyHex = Buffer.from(spki.subarray(-32)).toString("hex");
  const privateKeyHex = Buffer.from(pkcs8.subarray(-32)).toString("hex");
  const accountAddress = makeTestnetFixtureAddress(seedByte);
  return {
    accountAddress,
    privateKeyHex,
    publicKeyHex,
    balanceMicroCcd,
    nonce,
    tokenBalances: tokenBalances ?? {
      USDR: 100_000_000n,
      EURR: 100_000_000n,
    },
  };
}

/**
 * Builds an in-memory `FacilitatorConcordiumSigner` that runs real `@concordium/web-sdk`
 * Ed25519 transaction signature verification (Rules 1-9 of ExactConcordiumScheme) for BOTH
 * native CCD and Concordium PLT (`TokenUpdate`) transfers without network calls.
 */
export function createOfflineFacilitatorSigner(opts: {
  sponsorAccount: InMemoryConcordiumKeyAccount;
  knownAccounts: InMemoryConcordiumKeyAccount[];
  networkCaip2?: Network;
  tokenDecimals?: Record<string, number>;
}): { signer: FacilitatorConcordiumSigner; submittedTxs: string[] } {
  const submittedTxs: string[] = [];
  const accountMap = new Map(opts.knownAccounts.map((a) => [a.accountAddress, a]));
  accountMap.set(opts.sponsorAccount.accountAddress, opts.sponsorAccount);
  const network = opts.networkCaip2 ?? CONCORDIUM_TESTNET_CAIP2;
  const sponsorSignableSigner = buildBasicAccountSigner(opts.sponsorAccount.privateKeyHex);
  const tokenDecimalsMap: Record<string, number> = {
    USDR: 6,
    EURR: 6,
    ...(opts.tokenDecimals ?? {}),
  };
  const recordedPayloads = new Map<
    string,
    { sender: string; recipient?: string; amount?: string; asset: string }
  >();

  const signer: FacilitatorConcordiumSigner = {
    getAddress: () => opts.sponsorAccount.accountAddress,
    getNetwork: () => network,
    getAccountInfo: async (address: string) => {
      const acct = accountMap.get(address);
      if (!acct) {
        throw new Error(`Unknown fixture Concordium account ${address}`);
      }
      return {
        accountAddress: AccountAddress.fromBase58(acct.accountAddress),
        accountNonce: SequenceNumber.create(acct.nonce),
        accountAmount: CcdAmount.fromMicroCcd(acct.balanceMicroCcd),
        accountThreshold: 1,
        accountCredentials: {
          0: {
            type: "normal",
            value: {
              contents: {
                credentialPublicKeys: {
                  threshold: 1,
                  keys: {
                    0: {
                      schemeId: "Ed25519",
                      verifyKey: acct.publicKeyHex,
                    },
                  },
                },
              },
            },
          },
        },
      } as unknown as AccountInfo;
    },
    addSponsorSignature: async (tx: SignableV1Transaction) => {
      const signable = Transaction.signableFromJSON(tx);
      if (signable.version !== 1) {
        throw new Error("Expected V1 sponsored transaction");
      }
      const sponsored = await Transaction.sponsor(signable, sponsorSignableSigner);
      return Transaction.toJSON(sponsored);
    },
    submitTransaction: async (signedTxJSON) => {
      const raw = JSON.stringify(signedTxJSON, (_, v) =>
        typeof v === "bigint" ? v.toString() : v,
      );
      const txHash = crypto.createHash("sha256").update(raw).digest("hex");
      const p = signedTxJSON as unknown as {
        payload?: {
          type?: string;
          toAddress?: string;
          amount?: string;
          tokenId?: string;
          operations?: unknown;
        };
        header?: { sender?: string };
      };
      const senderAddr = p.header?.sender ?? "";
      const senderAcct = accountMap.get(senderAddr);

      let recipient = p.payload?.toAddress;
      let amountStr = p.payload?.amount ? String(p.payload.amount) : undefined;
      let asset = "CCD";

      if (p.payload?.type === "tokenUpdate") {
        const decodedPlt = decodePltTransferFromPayload(p.payload);
        if ("error" in decodedPlt) {
          throw new Error(`Invalid PLT tokenUpdate payload on submit: ${decodedPlt.error}`);
        }
        recipient = decodedPlt.recipient;
        amountStr = decodedPlt.amountAtomic.toString();
        asset = decodedPlt.tokenId;
        if (senderAcct) {
          const curBal = senderAcct.tokenBalances?.[decodedPlt.tokenId] ?? 0n;
          if (curBal < decodedPlt.amountAtomic) {
            throw new Error("Insufficient PLT balance during submission");
          }
          if (!senderAcct.tokenBalances) senderAcct.tokenBalances = {};
          senderAcct.tokenBalances[decodedPlt.tokenId] = curBal - decodedPlt.amountAtomic;
          senderAcct.nonce += 1n;
        }
      } else if (senderAcct && amountStr) {
        const ccdAmt = BigInt(amountStr);
        if (senderAcct.balanceMicroCcd >= ccdAmt) {
          senderAcct.balanceMicroCcd -= ccdAmt;
        }
        senderAcct.nonce += 1n;
      }

      recordedPayloads.set(txHash, {
        sender: senderAddr,
        recipient,
        amount: amountStr,
        asset,
      });
      submittedTxs.push(txHash);
      return txHash;
    },
    waitForFinalization: async (txHash: string): Promise<TransactionInfo> => {
      const meta = recordedPayloads.get(txHash);
      return {
        txHash,
        status: "finalized",
        sender: meta?.sender ?? "",
        recipient: meta?.recipient,
        amount: meta?.amount,
        asset: meta?.asset ?? "CCD",
      };
    },
    getTokenBalance: async (address: string, tokenId: string) => {
      const acct = accountMap.get(address);
      if (!acct) return 0n;
      const direct = acct.tokenBalances?.[tokenId];
      if (direct !== undefined) return direct;
      const upperKey = Object.keys(acct.tokenBalances ?? {}).find(
        (k) => k.toUpperCase() === tokenId.toUpperCase(),
      );
      return upperKey ? acct.tokenBalances?.[upperKey] ?? 0n : 0n;
    },
    getTokenDecimals: async (tokenId: string) => {
      const direct = tokenDecimalsMap[tokenId];
      if (direct !== undefined) return direct;
      const upperKey = Object.keys(tokenDecimalsMap).find(
        (k) => k.toUpperCase() === tokenId.toUpperCase(),
      );
      if (upperKey !== undefined) return tokenDecimalsMap[upperKey]!;
      throw new Error(`Unknown PLT token decimals for ${tokenId}`);
    },
  };

  return { signer, submittedTxs };
}

/**
 * Signs a real Concordium V1 sponsored CCD transfer transaction payload compatible with ExactConcordiumScheme.
 */
export async function buildSponsoredCcdPaymentPayload(params: {
  senderAddress: string;
  senderPrivateKeyHex: string;
  senderNonce: bigint | number;
  payTo: string;
  feePayer: string;
  amountMicroCcd: string;
  network?: Network;
  expiryEpochSeconds?: number;
  maxTimeoutSeconds?: number;
}): Promise<PaymentPayload> {
  const network = params.network ?? CONCORDIUM_TESTNET_CAIP2;
  const maxTimeoutSeconds = params.maxTimeoutSeconds ?? 120;
  const nowSec = Math.floor(Date.now() / 1000);
  const expirySec = params.expiryEpochSeconds ?? nowSec + 90;

  const signable = Transaction.transfer({
    toAddress: AccountAddress.fromBase58(params.payTo),
    amount: CcdAmount.fromMicroCcd(BigInt(params.amountMicroCcd)),
  })
    .addMetadata({
      sender: AccountAddress.fromBase58(params.senderAddress),
      nonce: SequenceNumber.create(BigInt(params.senderNonce)),
      expiry: TransactionExpiry.fromEpochSeconds(expirySec),
    })
    .addSponsor(AccountAddress.fromBase58(params.feePayer))
    .build();

  const signed = await Transaction.sign(signable, buildBasicAccountSigner(params.senderPrivateKeyHex));
  const jsonSafe = toJsonSafe(Transaction.toJSON(signed)) as Record<string, unknown>;

  return {
    x402Version: 2,
    accepted: {
      scheme: "exact",
      network,
      asset: "CCD",
      amount: params.amountMicroCcd,
      payTo: params.payTo,
      maxTimeoutSeconds,
      extra: {
        feePayer: params.feePayer,
      },
    },
    payload: {
      signedTransaction: jsonSafe,
      sender: params.senderAddress,
    },
  };
}

/**
 * Signs a real Concordium V1 sponsored Protocol-Level Token (PLT, e.g. USDR or EURR)
 * `TokenUpdate` CBOR transfer transaction compatible with `@x402/concordium`.
 */
export async function buildSponsoredPltPaymentPayload(params: {
  senderAddress: string;
  senderPrivateKeyHex: string;
  senderNonce: bigint | number;
  payTo: string;
  feePayer: string;
  tokenId: string;
  amountAtomic: string;
  decimals?: number;
  network?: Network;
  expiryEpochSeconds?: number;
  maxTimeoutSeconds?: number;
}): Promise<PaymentPayload> {
  const network = params.network ?? CONCORDIUM_TESTNET_CAIP2;
  const maxTimeoutSeconds = params.maxTimeoutSeconds ?? 120;
  const decimals = params.decimals ?? 6;
  const nowSec = Math.floor(Date.now() / 1000);
  const expirySec = params.expiryEpochSeconds ?? nowSec + 90;

  const operations = [
    {
      [TokenOperationType.Transfer]: {
        amount: TokenAmount.create(BigInt(params.amountAtomic), decimals),
        recipient: CborAccountAddress.fromAccountAddress(AccountAddress.fromBase58(params.payTo)),
        memo: undefined,
      },
    },
  ];

  const signable = Transaction.tokenUpdate({
    tokenId: TokenId.fromString(params.tokenId),
    operations: Cbor.encode(operations),
  })
    .addMetadata({
      sender: AccountAddress.fromBase58(params.senderAddress),
      nonce: SequenceNumber.create(BigInt(params.senderNonce)),
      expiry: TransactionExpiry.fromEpochSeconds(expirySec),
    })
    .addSponsor(AccountAddress.fromBase58(params.feePayer))
    .build();

  const signed = await Transaction.sign(signable, buildBasicAccountSigner(params.senderPrivateKeyHex));
  const jsonSafe = toJsonSafe(Transaction.toJSON(signed)) as Record<string, unknown>;

  return {
    x402Version: 2,
    accepted: {
      scheme: "exact",
      network,
      asset: params.tokenId,
      amount: params.amountAtomic,
      payTo: params.payTo,
      maxTimeoutSeconds,
      extra: {
        feePayer: params.feePayer,
      },
    },
    payload: {
      signedTransaction: jsonSafe,
      sender: params.senderAddress,
    },
  };
}

export interface ProtectedGatewayRequest {
  resourcePath: string;
  tokenAddress: string;
  /** Static CIS-8 key-binding proof. Identifies the key; it does not authorize this request. */
  intentProof: Cis8KeyBindingProof;
  intentSummary: string;
  /** Per-request intent signed with the CIS-8 key. Required on the paid path. */
  requestIntent?: SignedRequestIntent;
  sessionId?: string;
  zkpPresentation?: ZkpPresentationSubmission;
  paymentPayload?: PaymentPayload;
  minAge?: number;
  requireEuResidency?: boolean;
  allowedJurisdictions?: readonly string[];
  blockedJurisdictions?: readonly string[];
  enforceSanctionsDenylist?: boolean;
  /** Optional custom registry data for isolated deterministic verification/Breaker tests */
  customRecord?: RawAgentRecord | null;
  customCardRawText?: string | null;
}

export interface ProtectedGatewayDecision {
  ok: boolean;
  httpStatus: number;
  reasonCode: string;
  errorCode?: AegisErrorCode;
  detail: string;
  badgeReport?: BadgeVerificationReport;
  paymentRequired?: {
    x402Version: number;
    accepts: PaymentRequirements[];
    extensions: Record<string, unknown>;
  };
  paymentReceipt?: X402SponsoredPaymentReceipt;
  auditRecord: Article12AuditRecord;
  resourceData?: Record<string, unknown>;
}

/** Server-authoritative x402 payment window (seconds) used for both 402 challenges and settlement. */
export const SERVER_MAX_TIMEOUT_SECONDS = AEGIS_PAYMENT_WINDOW_SECONDS;

function mapIntentReasonToErrorCode(reason: RequestIntentReasonCode): AegisErrorCode {
  switch (reason) {
    case "INTENT_SIGNATURE_REQUIRED":
    case "INTENT_SIGNATURE_INVALID":
      return "ERR_IDENTITY_UNVERIFIED";
    case "INTENT_EXPIRED":
    case "INTENT_NOT_YET_VALID":
      return "ERR_EXPIRED";
    case "INTENT_REPLAY":
    case "INTENT_CACHE_CAPACITY_EXCEEDED":
      return "ERR_REPLAY";
    default:
      return "ERR_INTENT_INVALID";
  }
}

/** Machine-readable description of the per-request intent a client must sign. */
export function describeRequestIntentRequirement() {
  return {
    domain: REQUEST_INTENT_DOMAIN,
    version: REQUEST_INTENT_VERSION,
    message:
      "AEGIS402_INTENT|v1|network|resourcePath|tokenAddress|challengeId|nonce|issuedAt|expiresAt|ownerAccount|payerAccount|payToAccount|asset|amountAtomic|sha256(intentSummary)",
    signWith: "The CIS-8 external key bound to the CIS-8004 badge (ethereum-personal-sign or solana-ed25519).",
    accountForm: "Canonical alias-0 Base58",
    maxLifetimeSeconds: REQUEST_INTENT_MAX_LIFETIME_SECONDS,
    clockSkewSeconds: REQUEST_INTENT_CLOCK_SKEW_SECONDS,
    nonce: "16 to 64 random bytes, lowercase hex, single use",
  };
}

function mapFacilitatorReasonToErrorCode(reason: string): AegisErrorCode {
  if (reason.includes("expired") || reason.includes("expiry")) {
    return "ERR_EXPIRED";
  }
  if (reason === "ERR_REPLAY") {
    return "ERR_REPLAY";
  }
  if (reason === "ERR_CAP_EXCEEDED") {
    return "ERR_CAP_EXCEEDED";
  }
  if (reason === "ERR_MALFORMED_HEADER") {
    return "ERR_MALFORMED_HEADER";
  }
  return "ERR_PAYMENT_INVALID";
}

export class Aegis402FirewallEngine {
  readonly network: ConcordiumNetworkId;
  readonly networkCaip2: Network;
  readonly payToAddress: string;
  readonly feePayerAddress: string;
  readonly paymentAsset: string;
  readonly priceMicroCcd: string;
  readonly priceAtomic: string;
  readonly registryClient: ConcordiumRegistryClient;
  readonly zkpGate: ZkpVerifyAccessGate;
  readonly auditLedger: Article12AuditLedger;
  readonly replayCache: BoundedReplayCache;
  readonly circuitBreaker: AgentSpendCircuitBreaker;
  readonly intentNonceCache: RequestIntentNonceCache;
  readonly facilitatorScheme: ConcordiumFacilitatorScheme;
  readonly serverScheme: ConcordiumServerScheme;
  readonly settlementMode: X402SponsoredPaymentReceipt["mode"];
  private readonly nowFn: () => number;
  private readonly defaultEnforceSanctionsDenylist: boolean;
  private readonly defaultAllowedJurisdictions?: readonly string[];
  private readonly defaultBlockedJurisdictions?: readonly string[];

  constructor(opts?: {
    network?: ConcordiumNetworkId;
    payToAddress?: string;
    paymentAsset?: string;
    priceMicroCcd?: string;
    priceAtomic?: string;
    registryClient?: ConcordiumRegistryClient;
    zkpGate?: ZkpVerifyAccessGate;
    zkpGateOptions?: ZkpVerifyAccessGateOptions;
    auditLedger?: Article12AuditLedger;
    auditLedgerOptions?: Article12AuditLedgerOptions;
    replayCache?: BoundedReplayCache;
    replayCacheOptions?: ReplayCacheOptions;
    circuitBreaker?: AgentSpendCircuitBreaker;
    circuitBreakerOptions?: VelocityCapConfig;
    intentNonceCache?: RequestIntentNonceCache;
    intentNonceCacheOptions?: RequestIntentNonceCacheOptions;
    /** Optional durable state directory persisting replay caches, ZKP consumed challenges, and the Article 12 hash chain across restarts (`":memory:"` or omitted = in-memory). */
    stateDir?: string;
    enforceSanctionsDenylist?: boolean;
    allowedJurisdictions?: readonly string[];
    blockedJurisdictions?: readonly string[];
    nowFn?: () => number;
    liveFacilitator?: { address: string; privateKeyHex: string };
    offlineFacilitatorSigner?: FacilitatorConcordiumSigner;
  }) {
    this.network = opts?.network ?? "testnet";
    const netCfg = CONCORDIUM_NETWORKS[this.network];
    this.networkCaip2 = netCfg.caip2 as Network;
    this.paymentAsset = opts?.paymentAsset ?? "CCD";
    this.priceAtomic = opts?.priceAtomic ?? opts?.priceMicroCcd ?? "100000"; // 0.10 CCD / 0.10 USDR
    this.priceMicroCcd = this.priceAtomic;
    this.nowFn = opts?.nowFn ?? Date.now;
    this.defaultEnforceSanctionsDenylist = opts?.enforceSanctionsDenylist ?? false;
    this.defaultAllowedJurisdictions = opts?.allowedJurisdictions;
    this.defaultBlockedJurisdictions = opts?.blockedJurisdictions;

    const durableDir = isDiskPersistencePath(opts?.stateDir) ? opts.stateDir.trim() : undefined;

    this.registryClient =
      opts?.registryClient ?? new ConcordiumRegistryClient({ defaultNetwork: this.network });
    this.zkpGate =
      opts?.zkpGate ??
      new ZkpVerifyAccessGate({
        nowFn: this.nowFn,
        persistencePath: durableDir
          ? path.join(durableDir, "zkp-consumed-challenges.json")
          : undefined,
        ...opts?.zkpGateOptions,
      });
    this.auditLedger =
      opts?.auditLedger ??
      new Article12AuditLedger({
        persistencePath: durableDir
          ? path.join(durableDir, "article12-audit-ledger.jsonl")
          : undefined,
        ...opts?.auditLedgerOptions,
      });
    this.replayCache =
      opts?.replayCache ??
      new BoundedReplayCache({
        nowFn: this.nowFn,
        persistencePath: durableDir ? path.join(durableDir, "replay-cache.json") : undefined,
        ...opts?.replayCacheOptions,
      });
    this.circuitBreaker =
      opts?.circuitBreaker ??
      new AgentSpendCircuitBreaker({
        nowFn: this.nowFn,
        ...opts?.circuitBreakerOptions,
      });
    this.intentNonceCache =
      opts?.intentNonceCache ??
      new RequestIntentNonceCache({
        nowEpochSecondsFn: () => Math.floor(this.nowFn() / 1000),
        persistencePath: durableDir ? path.join(durableDir, "intent-nonces.json") : undefined,
        ...opts?.intentNonceCacheOptions,
      });
    this.serverScheme = new ConcordiumServerScheme();

    if (opts?.liveFacilitator) {
      const [host, port] = parseGrpcUrl(getConcordiumGrpcUrl(this.networkCaip2));
      const facSigner = toConcordiumFacilitatorSigner(
        opts.liveFacilitator.address,
        opts.liveFacilitator.privateKeyHex,
        { host, port, useTls: true, network: this.networkCaip2 },
      );
      this.feePayerAddress = facSigner.getAddress();
      this.payToAddress = opts?.payToAddress ?? makeTestnetFixtureAddress(99);
      this.facilitatorScheme = new ConcordiumFacilitatorScheme({ signer: facSigner });
      this.settlementMode = "live-testnet-bft";
    } else if (opts?.offlineFacilitatorSigner) {
      this.feePayerAddress = opts.offlineFacilitatorSigner.getAddress();
      this.payToAddress = opts?.payToAddress ?? makeTestnetFixtureAddress(99);
      this.facilitatorScheme = new ConcordiumFacilitatorScheme({
        signer: opts.offlineFacilitatorSigner,
      });
      this.settlementMode = "facilitator-verified-simulated";
    } else {
      const defaultSponsor = createInMemoryEd25519ConcordiumAccount(11, 250_000_000n, 1n);
      const { signer } = createOfflineFacilitatorSigner({
        sponsorAccount: defaultSponsor,
        knownAccounts: [],
        networkCaip2: this.networkCaip2,
      });
      this.feePayerAddress = signer.getAddress();
      this.payToAddress = opts?.payToAddress ?? makeTestnetFixtureAddress(99);
      this.facilitatorScheme = new ConcordiumFacilitatorScheme({ signer });
      this.settlementMode = "facilitator-verified-simulated";
    }
  }

  async buildPaymentRequirements(maxTimeoutSeconds = SERVER_MAX_TIMEOUT_SECONDS): Promise<PaymentRequirements> {
    const parsed = await this.serverScheme.parsePrice(
      { amount: this.priceAtomic, asset: this.paymentAsset },
      this.networkCaip2,
    );
    const enhanced = await this.serverScheme.enhancePaymentRequirements(
      {
        scheme: "exact",
        network: this.networkCaip2,
        asset: parsed.asset,
        amount: parsed.amount,
        payTo: this.payToAddress,
        maxTimeoutSeconds,
        extra: {},
      },
      {
        x402Version: 2,
        scheme: "exact",
        network: this.networkCaip2,
        extra: { feePayer: this.feePayerAddress },
      },
      [],
    );
    return enhanced;
  }

  async issue402Challenge(params?: {
    minAge?: number;
    requireEuResidency?: boolean;
    allowedJurisdictions?: readonly string[];
    blockedJurisdictions?: readonly string[];
    enforceSanctionsDenylist?: boolean;
    bindingContext?: ZkpChallengeBinding;
  }) {
    const requirements = await this.buildPaymentRequirements();
    const zkpPolicy = this.zkpGate.issueChallenge({
      minAge: params?.minAge ?? 18,
      requireEuResidency: params?.requireEuResidency ?? false,
      allowedJurisdictions: params?.allowedJurisdictions ?? this.defaultAllowedJurisdictions,
      blockedJurisdictions: params?.blockedJurisdictions ?? this.defaultBlockedJurisdictions,
      enforceSanctionsDenylist:
        params?.enforceSanctionsDenylist ?? this.defaultEnforceSanctionsDenylist,
      bindingContext: params?.bindingContext,
    });
    const cfg = CONCORDIUM_NETWORKS[this.network];
    return {
      x402Version: 2,
      accepts: [requirements],
      extensions: {
        concordiumZkpPolicy: zkpPolicy,
        aegisRequestIntent: describeRequestIntentRequirement(),
        trustedRegistry: {
          network: this.network,
          cis8004: `${cfg.cis8004Contract.index},${cfg.cis8004Contract.subindex}`,
          cis8: `${cfg.cis8Contract.index},${cfg.cis8Contract.subindex}`,
        },
      },
    };
  }

  /**
   * Builds the intent fields a client must sign for a paid request on this engine, using the
   * engine's own payTo, asset and price. Clients still sign locally with their CIS-8 key.
   */
  async buildRequestIntentFields(params: {
    resourcePath: string;
    tokenAddress: string;
    challengeId: string;
    ownerAccount: string;
    payerAccount: string;
    intentSummary: string;
    nowEpochSeconds?: number;
    lifetimeSeconds?: number;
    nonceHex?: string;
  }): Promise<RequestIntentFields> {
    const requirements = await this.buildPaymentRequirements();
    return buildRequestIntentFields({
      ...params,
      network: this.networkCaip2,
      payToAccount: requirements.payTo,
      asset: requirements.asset,
      amountAtomic: requirements.amount,
      nowEpochSeconds: params.nowEpochSeconds ?? Math.floor(this.nowFn() / 1000),
    });
  }

  async evaluateProtectedRequest(req: ProtectedGatewayRequest): Promise<ProtectedGatewayDecision> {
    const minAge = req.minAge ?? 18;
    const challengeId = req.zkpPresentation?.challengeId ?? "none";
    const nowMs = this.nowFn();
    let intentEvidence: Article12RequestIntentEvidence = {
      status: "NOT_EVALUATED",
      reasonCode: "SKIPPED",
      intentSummarySigned: false,
    };

    const logDecision = (opts: {
      decision: "ALLOW" | "DENY";
      reasonCode: string;
      errorCode?: AegisErrorCode;
      badgeReport?: BadgeVerificationReport;
      zkpValid: boolean;
      zkpReasonCode: string;
      zkpDigest?: string;
      settlement: X402SponsoredPaymentReceipt | null;
    }): Article12AuditRecord => {
      const rec = buildArticle12AuditRecord({
        decision: opts.decision,
        reasonCode: opts.reasonCode,
        errorCode: opts.errorCode,
        network: this.network,
        resourcePath: req.resourcePath,
        chain: req.intentProof.chain,
        agentAddress: req.intentProof.address,
        intentSummary: req.intentSummary,
        intentSignatureHex:
          typeof req.requestIntent?.signature_hex === "string"
            ? req.requestIntent.signature_hex
            : undefined,
        cis8BindingSignatureHex: req.intentProof.proof.signature_hex,
        requestIntent: intentEvidence,
        tokenAddress: req.tokenAddress,
        tokenId: opts.badgeReport?.tokenId,
        ownerAccount: opts.badgeReport?.ownerAccount,
        badgeValid: opts.badgeReport?.badgeValid ?? false,
        cis8Namespace: req.intentProof.externalKey.namespace,
        cis8PublicKeyHex: req.intentProof.externalKey.public_key_hex,
        challengeId,
        minAgeRequired: minAge,
        zkpValid: opts.zkpValid,
        zkpReasonCode: opts.zkpReasonCode,
        zkpProofDigestHex: opts.zkpDigest,
        x402Settlement: opts.settlement,
        now: new Date(nowMs),
      });
      return this.auditLedger.append(rec);
    };

    // Gate 1: Verify caller's cross-chain external key signature (EVM personal_sign or Solana ed25519)
    const sigOk = await verifyCis8ProofLocally(req.intentProof);
    if (!sigOk) {
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: "INVALID_EXTERNAL_SIGNATURE",
        errorCode: "ERR_IDENTITY_UNVERIFIED",
        zkpValid: false,
        zkpReasonCode: "SKIPPED",
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: 403,
        reasonCode: "INVALID_EXTERNAL_SIGNATURE",
        errorCode: "ERR_IDENTITY_UNVERIFIED",
        detail: `Caller ${req.intentProof.chain} signature failed verification for ${req.intentProof.address}.`,
        auditRecord,
      };
    }

    // Gate 2: Resolve & verify CIS-8004 Badge + Agent Card SHA-256 + CIS-8 external key binding
    const badgeReport = await this.registryClient.verifyAgentBadge({
      tokenAddress: req.tokenAddress,
      network: this.network,
      customRecord: req.customRecord,
      customCardRawText: req.customCardRawText,
      expectedCis8Key: {
        namespace: req.intentProof.externalKey.namespace,
        publicKeyHex: req.intentProof.externalKey.public_key_hex,
      },
    });

    if (!badgeReport.badgeValid) {
      const topIssue = badgeReport.issues[0];
      const reasonCode =
        topIssue?.field === "status"
          ? "BADGE_REVOKED"
          : topIssue?.field === "metadata_hash"
            ? "CARD_HASH_MISMATCH"
            : topIssue?.field === "external_reference"
              ? "UNVERIFIED_EXTERNAL_KEY"
              : "BADGE_VERIFICATION_FAILED";
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode,
        errorCode: "ERR_IDENTITY_UNVERIFIED",
        badgeReport,
        zkpValid: false,
        zkpReasonCode: "SKIPPED",
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: 403,
        reasonCode,
        errorCode: "ERR_IDENTITY_UNVERIFIED",
        detail: topIssue?.message ?? "Agent badge verification failed.",
        badgeReport,
        auditRecord,
      };
    }

    // Gate 2b: the CIS-8 proof must name the badge's accountable owner. Without this, a key
    // registered for one Concordium account could present itself on behalf of a different owner.
    const canonProofOwner = canonicalConcordiumAccount(req.intentProof.concordiumAccount);
    if (canonProofOwner === null || canonProofOwner !== canonicalConcordiumAccount(badgeReport.ownerAccount)) {
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: "CIS8_OWNER_MISMATCH",
        errorCode: "ERR_IDENTITY_UNVERIFIED",
        badgeReport,
        zkpValid: false,
        zkpReasonCode: "SKIPPED",
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: 403,
        reasonCode: "CIS8_OWNER_MISMATCH",
        errorCode: "ERR_IDENTITY_UNVERIFIED",
        detail: `CIS-8 proof names Concordium account '${String(req.intentProof.concordiumAccount)}', but the badge owner is '${String(badgeReport.ownerAccount)}'.`,
        badgeReport,
        auditRecord,
      };
    }

    // Gate 3: Zero-Knowledge Verify & Access check (without storing personal attributes)
    if (!req.zkpPresentation) {
      const paymentRequired = await this.issue402Challenge({
        minAge,
        requireEuResidency: req.requireEuResidency,
        allowedJurisdictions: req.allowedJurisdictions,
        blockedJurisdictions: req.blockedJurisdictions,
        enforceSanctionsDenylist: req.enforceSanctionsDenylist,
        bindingContext: {
          sessionId: req.sessionId,
          resourcePath: req.resourcePath,
          agentAddress: req.intentProof.address,
          expectedHolderAccount: badgeReport.ownerAccount,
        },
      });
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: "PAYMENT_AND_ZKP_REQUIRED",
        errorCode: "ERR_PAYMENT_REQUIRED",
        badgeReport,
        zkpValid: false,
        zkpReasonCode: "MISSING_ZKP_PRESENTATION",
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: 402,
        reasonCode: "PAYMENT_AND_ZKP_REQUIRED",
        errorCode: "ERR_PAYMENT_REQUIRED",
        detail: "Identity badge passed; complete ZKP statement challenge and x402 sponsored payment.",
        badgeReport,
        paymentRequired,
        auditRecord,
      };
    }

    const zkpRes = this.zkpGate.verifyPresentation(req.zkpPresentation, {
      expectedContext: {
        sessionId: req.sessionId,
        resourcePath: req.resourcePath,
        agentAddress: req.intentProof.address,
        expectedHolderAccount: badgeReport.ownerAccount,
      },
    });
    if (!zkpRes.valid) {
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: zkpRes.reasonCode,
        errorCode: zkpRes.errorCode,
        badgeReport,
        zkpValid: false,
        zkpReasonCode: zkpRes.reasonCode,
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: 403,
        reasonCode: zkpRes.reasonCode,
        errorCode: zkpRes.errorCode,
        detail: zkpRes.detail,
        badgeReport,
        auditRecord,
      };
    }

    // Gate 4: Authoritative x402 Binding, Replay Cache, Velocity/Daily-Cap Breaker & Settlement
    if (!req.paymentPayload) {
      const paymentRequired = await this.issue402Challenge({
        minAge,
        requireEuResidency: req.requireEuResidency,
        allowedJurisdictions: req.allowedJurisdictions,
        blockedJurisdictions: req.blockedJurisdictions,
        enforceSanctionsDenylist: req.enforceSanctionsDenylist,
      });
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: "X402_PAYMENT_REQUIRED",
        errorCode: "ERR_PAYMENT_REQUIRED",
        badgeReport,
        zkpValid: true,
        zkpReasonCode: zkpRes.reasonCode,
        zkpDigest: zkpRes.proofDigestHex,
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: 402,
        reasonCode: "X402_PAYMENT_REQUIRED",
        errorCode: "ERR_PAYMENT_REQUIRED",
        detail: `ZKP verified; attach x402 PAYMENT-SIGNATURE header for sponsored ${this.paymentAsset} settlement.`,
        badgeReport,
        paymentRequired,
        auditRecord,
      };
    }

    // Construct authoritative server PaymentRequirements (NEVER trust client's req.paymentPayload.accepted)
    // The expiry window is server policy: never derive it from client-supplied `accepted` fields.
    const serverRequirements = await this.buildPaymentRequirements(SERVER_MAX_TIMEOUT_SECONDS);

    const bindingCheck = validatePaymentAuthorizationBindings(
      req.paymentPayload,
      serverRequirements,
      { nowEpochSeconds: Math.floor(nowMs / 1000) },
    );
    if (!bindingCheck.valid) {
      const reason = bindingCheck.reasonCode ?? "x402_binding_invalid";
      const errCode = bindingCheck.errorCode ?? mapFacilitatorReasonToErrorCode(reason);
      const status = bindingCheck.httpStatus ?? 402;
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: reason,
        errorCode: errCode,
        badgeReport,
        zkpValid: true,
        zkpReasonCode: zkpRes.reasonCode,
        zkpDigest: zkpRes.proofDigestHex,
        settlement: {
          settled: false,
          mode: this.settlementMode,
          network: this.networkCaip2,
          asset: serverRequirements.asset,
          amountAtomic: serverRequirements.amount,
          payerAccount: bindingCheck.sender ?? "",
          payToAccount: serverRequirements.payTo,
          feeSponsorAccount: this.feePayerAddress,
          errorReason: reason,
          errorCode: errCode,
          settledAtUtc: new Date(nowMs).toISOString(),
        },
      });
      return {
        ok: false,
        httpStatus: status,
        reasonCode: reason,
        errorCode: errCode,
        detail: bindingCheck.detail ?? "x402 payment authorization failed binding check.",
        badgeReport,
        auditRecord,
      };
    }

    // Gate 4a: per-request intent signature. Verified fail-closed before any replay lock or
    // budget reservation, so a replayed or tampered intent cannot spend the agent's caps.
    const intentRes = await verifyRequestIntent(req.requestIntent, req.intentProof, {
      network: this.networkCaip2,
      resourcePath: req.resourcePath,
      tokenAddress: req.tokenAddress,
      challengeId: req.zkpPresentation.challengeId,
      ownerAccount: badgeReport.ownerAccount ?? "",
      payerAccount: bindingCheck.sender ?? "",
      payToAccount: serverRequirements.payTo,
      asset: serverRequirements.asset,
      amountAtomic: (bindingCheck.amountAtomic ?? BigInt(serverRequirements.amount)).toString(),
      intentSummary: req.intentSummary,
      nowEpochSeconds: Math.floor(nowMs / 1000),
    });
    let intentReason: RequestIntentReasonCode = intentRes.reasonCode;
    let intentStatus = intentRes.httpStatus;
    let intentDetail = intentRes.detail;
    if (intentRes.valid && req.requestIntent) {
      const nonceKey = RequestIntentNonceCache.keyFor(
        req.intentProof.externalKey.public_key_hex,
        req.requestIntent.fields.nonce,
      );
      const consumed = this.intentNonceCache.consumeDetailed(
        nonceKey,
        req.requestIntent.fields.expiresAt,
        Math.floor(nowMs / 1000),
      );
      if (!consumed.allowed) {
        intentReason = consumed.reasonCode === "OK" ? "INTENT_REPLAY" : consumed.reasonCode;
        intentStatus = consumed.httpStatus;
        intentDetail = consumed.detail ?? "Request intent nonce was already used.";
      }
    }
    const signedFields = req.requestIntent?.fields;
    const safeIso = (sec: unknown) =>
      Number.isSafeInteger(sec) && (sec as number) >= 0 && (sec as number) < 253402300800
        ? new Date((sec as number) * 1000).toISOString()
        : undefined;
    intentEvidence = {
      status: !req.requestIntent
        ? "NOT_PRESENTED"
        : intentReason === "INTENT_VERIFIED"
          ? "VERIFIED"
          : "REJECTED",
      reasonCode: intentReason,
      intentSummarySigned: intentReason === "INTENT_VERIFIED",
      scheme: req.requestIntent?.scheme,
      nonce: typeof signedFields?.nonce === "string" ? signedFields.nonce : undefined,
      issuedAtUtc: safeIso(signedFields?.issuedAt),
      expiresAtUtc: safeIso(signedFields?.expiresAt),
      payloadSha256Hex: intentRes.payloadSha256Hex,
    };
    if (intentReason !== "INTENT_VERIFIED") {
      const errCode = mapIntentReasonToErrorCode(intentReason);
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: intentReason,
        errorCode: errCode,
        badgeReport,
        zkpValid: true,
        zkpReasonCode: zkpRes.reasonCode,
        zkpDigest: zkpRes.proofDigestHex,
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: intentStatus,
        reasonCode: intentReason,
        errorCode: errCode,
        detail: intentDetail,
        badgeReport,
        auditRecord,
      };
    }

    // Atomic replay cache & concurrent in-flight lock acquisition
    const replayKeys = bindingCheck.replayKeys ?? [];
    const replayLock = this.replayCache.tryAcquire(replayKeys, nowMs);
    if (!replayLock.allowed) {
      const replayReason = replayLock.reasonCode ?? "ERR_REPLAY";
      const replayErrCode = replayLock.errorCode ?? "ERR_REPLAY";
      const replayStatus = replayLock.httpStatus ?? 409;
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: replayReason,
        errorCode: replayErrCode,
        badgeReport,
        zkpValid: true,
        zkpReasonCode: zkpRes.reasonCode,
        zkpDigest: zkpRes.proofDigestHex,
        settlement: {
          settled: false,
          mode: this.settlementMode,
          network: this.networkCaip2,
          asset: serverRequirements.asset,
          amountAtomic: serverRequirements.amount,
          payerAccount: bindingCheck.sender ?? "",
          payToAccount: serverRequirements.payTo,
          feeSponsorAccount: this.feePayerAddress,
          errorReason: replayReason,
          errorCode: replayErrCode,
          settledAtUtc: new Date(nowMs).toISOString(),
        },
      });
      return {
        ok: false,
        httpStatus: replayStatus,
        reasonCode: replayReason,
        errorCode: replayErrCode,
        detail: replayLock.detail ?? "Payment authorization replay rejected.",
        badgeReport,
        auditRecord,
      };
    }

    // Per-agent velocity & 24h spending cap circuit breaker reservation
    const agentKey = `${this.network}:${req.tokenAddress}:${req.intentProof.address.toLowerCase()}`;
    const payerKey = `${this.network}:payer:${bindingCheck.sender ?? ""}`;
    const budgetReservation = this.circuitBreaker.reserve({
      agentKey,
      payerKey,
      asset: serverRequirements.asset,
      amountAtomic: bindingCheck.amountAtomic ?? BigInt(serverRequirements.amount),
      nowOverrideMs: nowMs,
    });
    if (!budgetReservation.allowed) {
      this.replayCache.abort(replayKeys);
      const errCode = budgetReservation.errorCode ?? "ERR_CAP_EXCEEDED";
      const reason = budgetReservation.reasonCode ?? "ERR_CAP_EXCEEDED";
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: reason,
        errorCode: errCode,
        badgeReport,
        zkpValid: true,
        zkpReasonCode: zkpRes.reasonCode,
        zkpDigest: zkpRes.proofDigestHex,
        settlement: {
          settled: false,
          mode: this.settlementMode,
          network: this.networkCaip2,
          asset: serverRequirements.asset,
          amountAtomic: serverRequirements.amount,
          payerAccount: bindingCheck.sender ?? "",
          payToAccount: serverRequirements.payTo,
          feeSponsorAccount: this.feePayerAddress,
          errorReason: reason,
          errorCode: errCode,
          settledAtUtc: new Date(nowMs).toISOString(),
        },
      });
      return {
        ok: false,
        httpStatus: 429,
        reasonCode: reason,
        errorCode: errCode,
        detail: budgetReservation.detail ?? "Agent velocity or daily spending cap exceeded.",
        badgeReport,
        auditRecord,
      };
    }

    let settleRes: Awaited<ReturnType<ConcordiumFacilitatorScheme["settle"]>>;
    try {
      settleRes = await this.facilitatorScheme.settle(req.paymentPayload, serverRequirements);
    } catch (err) {
      budgetReservation.release();
      this.replayCache.abort(replayKeys);
      const reason = err instanceof Error ? err.message : "x402_facilitator_exception";
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: reason,
        errorCode: "ERR_PAYMENT_INVALID",
        badgeReport,
        zkpValid: true,
        zkpReasonCode: zkpRes.reasonCode,
        zkpDigest: zkpRes.proofDigestHex,
        settlement: null,
      });
      return {
        ok: false,
        httpStatus: 402,
        reasonCode: reason,
        errorCode: "ERR_PAYMENT_INVALID",
        detail: `Facilitator exception during settlement: ${reason}`,
        badgeReport,
        auditRecord,
      };
    }

    if (!settleRes.success) {
      budgetReservation.release();
      this.replayCache.abort(replayKeys);
      const reason = settleRes.errorReason ?? "x402_verification_failed";
      const errCode = mapFacilitatorReasonToErrorCode(reason);
      const auditRecord = logDecision({
        decision: "DENY",
        reasonCode: reason,
        errorCode: errCode,
        badgeReport,
        zkpValid: true,
        zkpReasonCode: zkpRes.reasonCode,
        zkpDigest: zkpRes.proofDigestHex,
        settlement: {
          settled: false,
          mode: this.settlementMode,
          network: this.networkCaip2,
          asset: serverRequirements.asset,
          amountAtomic: serverRequirements.amount,
          payerAccount: settleRes.payer ?? "",
          payToAccount: serverRequirements.payTo,
          feeSponsorAccount: this.feePayerAddress,
          errorReason: reason,
          errorCode: errCode,
          settledAtUtc: new Date(nowMs).toISOString(),
        },
      });
      return {
        ok: false,
        httpStatus: 402,
        reasonCode: reason,
        errorCode: errCode,
        detail: `@x402/concordium facilitator rejected payment: ${reason}`,
        badgeReport,
        auditRecord,
      };
    }

    // Commit both replay cache entry and spending cap reservation atomically
    this.replayCache.commit(replayKeys, nowMs);
    budgetReservation.commit();

    const paymentReceipt: X402SponsoredPaymentReceipt = {
      settled: true,
      mode: this.settlementMode,
      network: this.networkCaip2,
      asset: serverRequirements.asset,
      amountAtomic: serverRequirements.amount,
      payerAccount: settleRes.payer ?? "",
      payToAccount: serverRequirements.payTo,
      feeSponsorAccount: this.feePayerAddress,
      transactionHash: settleRes.transaction,
      explorerUrl: getExplorerTxUrl(this.networkCaip2, settleRes.transaction),
      settledAtUtc: new Date(nowMs).toISOString(),
    };

    const auditRecord = logDecision({
      decision: "ALLOW",
      reasonCode: "VERIFIED_TRUSTED_SETTLEMENT",
      badgeReport,
      zkpValid: true,
      zkpReasonCode: zkpRes.reasonCode,
      zkpDigest: zkpRes.proofDigestHex,
      settlement: paymentReceipt,
    });

    return {
      ok: true,
      httpStatus: 200,
      reasonCode: "VERIFIED_TRUSTED_SETTLEMENT",
      detail:
        zkpRes.attestation === "wallet-zkp"
          ? `Verified CIS-8004 badge + CIS-8 external key + wallet-zkp bound to the challenge + gas-sponsored x402 ${serverRequirements.asset} settlement.`
          : `CIS-8004 badge + CIS-8 external key + simulated fixture ZKP (not a Concordium wallet proof) + gas-sponsored x402 ${serverRequirements.asset} settlement (${this.settlementMode}).`,
      badgeReport,
      paymentReceipt,
      auditRecord,
      resourceData: {
        signal: "ALPHA-CONCORDIUM-RISK-OK",
        protectedAsset: "EVM/Solana Multi-Venue Execution Signal",
        accountableOwner: badgeReport.ownerAccount,
        externalKey: `${req.intentProof.externalKey.namespace}:${req.intentProof.address}`,
        settlementAsset: serverRequirements.asset,
        settlementTxHash: settleRes.transaction,
      },
    };
  }
}

/**
 * Helper building a cohesive matched CIS-8004 + CIS-8 + AgentCard + Sponsor/Payer harness
 * for both automated integration tests and interactive Breaker Lab exploits.
 */
export async function createMatchedTrustedAgentScenario(chain: ExternalChainKind = "evm") {
  const sponsorAcct = createInMemoryEd25519ConcordiumAccount(11, 250_000_000n, 1n);
  const payerAcct = createInMemoryEd25519ConcordiumAccount(22, 50_000_000n, 1n);
  const ownerAcct = makeTestnetFixtureAddress(33);
  const payToAcct = makeTestnetFixtureAddress(44);
  const tokenAddress = "JyP9AEGIS402DemoBadge1";

  const { signer: offlineFacilitatorSigner } = createOfflineFacilitatorSigner({
    sponsorAccount: sponsorAcct,
    knownAccounts: [payerAcct],
  });

  const evmId = createEvmAgentIdentity();
  const solId = createSolanaAgentIdentity();

  const chosenCanon = buildLocalCis8CanonicalBytesHex({
    concordiumAccount: ownerAcct,
    namespace: chain === "evm" ? "eip155:1" : "solana:mainnet",
    keyType: chain === "evm" ? "secp256k1-uncompressed" : "ed25519",
    publicKeyHex: chain === "evm" ? evmId.publicKeyUncompressedHex : solId.publicKeyHex,
  });

  const intentProof =
    chain === "evm"
      ? await signCis8WithEvmKey({
          privateKeyHex: evmId.privateKeyHex,
          concordiumAccount: ownerAcct,
          canonicalBytesHex: chosenCanon,
        })
      : signCis8WithSolanaKey({
          identity: solId,
          concordiumAccount: ownerAcct,
          canonicalBytesHex: chosenCanon,
        });

  const cfg = CONCORDIUM_NETWORKS.testnet;
  const cardObj = {
    name: "Aegis402 Protected Risk Agent",
    description: "Cross-chain accountable agent on Concordium testnet.",
    url: "https://aegis402.local/.well-known/agent-card.json",
    version: "1.0.0",
    x402Support: true,
    active: true,
    capabilities: {
      extensions: [
        {
          uri: CONCORDIUM_BADGE_EXTENSION_URI,
          params: {
            tokenAddress: `${cfg.caip2}/cis-2:${tokenAddress}`,
            owner: { account: `${cfg.caip2}:${ownerAcct}` },
            agentWallet: `${cfg.caip2}:${payToAcct}`,
            contracts: {
              cis8004: `${cfg.caip2}:${cfg.cis8004Contract.index}.${cfg.cis8004Contract.subindex}`,
              cis8: `${cfg.caip2}:${cfg.cis8Contract.index}.${cfg.cis8Contract.subindex}`,
            },
          },
        },
      ],
    },
  };
  const cardRawText = JSON.stringify(cardObj, null, 2);
  const cardSha256Hex = crypto.createHash("sha256").update(cardRawText, "utf8").digest("hex");

  const validRecord: RawAgentRecord = {
    network: "testnet",
    token_address: tokenAddress,
    token_id: "9001",
    token_id_u64: 9001,
    owner_account: ownerAcct,
    agent_uri: "https://aegis402.local/.well-known/agent-card.json",
    metadata_hash_hex: cardSha256Hex,
    external_reference: {
      contract_address: cfg.cis8Contract,
      kind: "Cis8",
      key: intentProof.externalKey,
    },
    agent_wallet: payToAcct,
    status: "Active",
  };

  /** Signs request-intent fields with this harness's CIS-8 key. */
  const signIntent = async (fields: RequestIntentFields): Promise<SignedRequestIntent> =>
    chain === "evm"
      ? signRequestIntentWithEvmKey({ privateKeyHex: evmId.privateKeyHex, fields })
      : signRequestIntentWithSolanaKey({ identity: solId, fields });

  /**
   * Builds and signs a request intent for `engine`, defaulting to this harness's badge,
   * owner and payer. `mutate` lets adversarial tests change fields before signing.
   */
  const signIntentFor = async (
    engine: Aegis402FirewallEngine,
    params: {
      challengeId: string;
      intentSummary: string;
      resourcePath?: string;
      payerAccount?: string;
      nowEpochSeconds?: number;
      lifetimeSeconds?: number;
      mutate?: (fields: RequestIntentFields) => RequestIntentFields;
    },
  ): Promise<SignedRequestIntent> => {
    const fields = await engine.buildRequestIntentFields({
      resourcePath: params.resourcePath ?? "/api/protected/alpha-signal",
      tokenAddress,
      challengeId: params.challengeId,
      ownerAccount: ownerAcct,
      payerAccount: params.payerAccount ?? payerAcct.accountAddress,
      intentSummary: params.intentSummary,
      nowEpochSeconds: params.nowEpochSeconds,
      lifetimeSeconds: params.lifetimeSeconds,
    });
    return signIntent(params.mutate ? params.mutate(fields) : fields);
  };

  /**
   * Returns `req` with a request intent signed by this harness's key. The payer is read from
   * the attached x402 payload, so the intent matches what an honest agent would sign.
   */
  const attachIntent = async (
    engine: Aegis402FirewallEngine,
    req: ProtectedGatewayRequest,
  ): Promise<ProtectedGatewayRequest> => {
    const sender = (req.paymentPayload?.payload as { sender?: unknown } | undefined)?.sender;
    const payerAccount =
      typeof sender === "string" && canonicalConcordiumAccount(sender) ? sender : payerAcct.accountAddress;
    return {
      ...req,
      requestIntent: await signIntentFor(engine, {
        challengeId: req.zkpPresentation?.challengeId ?? "none",
        intentSummary: req.intentSummary,
        resourcePath: req.resourcePath,
        payerAccount,
      }),
    };
  };

  return {
    sponsorAcct,
    payerAcct,
    ownerAcct,
    payToAcct,
    tokenAddress,
    offlineFacilitatorSigner,
    evmId,
    solId,
    intentProof,
    cardRawText,
    validRecord,
    signIntent,
    signIntentFor,
    attachIntent,
  };
}

/**
 * Executes one of the 5 named adversarial exploit attempts against an Aegis402FirewallEngine.
 */
export async function executeBreakerScenario(
  engine: Aegis402FirewallEngine,
  attackId: BreakerAttackId,
): Promise<BreakerScenarioResult> {
  const harness = await createMatchedTrustedAgentScenario("evm");
  const baseEngine =
    engine.settlementMode === "facilitator-verified-simulated"
      ? new Aegis402FirewallEngine({
          network: engine.network,
          payToAddress: harness.payToAcct,
          offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
          zkpGate: engine.zkpGate,
          auditLedger: engine.auditLedger,
        })
      : engine;

  const policy = baseEngine.zkpGate.issueChallenge({ minAge: 18 });
  const validZkp = baseEngine.zkpGate.buildDeterministicFixturePresentation({
    policy,
    holderAccount: harness.ownerAcct,
    provesMinAge: 21,
  });
  const validPayment = await buildSponsoredCcdPaymentPayload({
    senderAddress: harness.payerAcct.accountAddress,
    senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
    senderNonce: harness.payerAcct.nonce,
    payTo: harness.payToAcct,
    feePayer: harness.sponsorAcct.accountAddress,
    amountMicroCcd: baseEngine.priceMicroCcd,
    network: baseEngine.networkCaip2,
  });

  const validSummary = "Breaker Lab honest agent request";
  const validIntent = await harness.signIntentFor(baseEngine, {
    challengeId: validZkp.challengeId,
    intentSummary: validSummary,
  });

  let expectedHttpStatus = 403;
  let expectedReasonCode = "";
  let title = "";
  let req: ProtectedGatewayRequest;

  switch (attackId) {
    case "rogue-unbound-key": {
      title = "Rogue Unbound EVM Key";
      expectedReasonCode = "UNVERIFIED_EXTERNAL_KEY";
      const rogueEvm = createEvmAgentIdentity();
      const rogueCanon = buildLocalCis8CanonicalBytesHex({
        concordiumAccount: harness.ownerAcct,
        namespace: "eip155:1",
        keyType: "secp256k1-uncompressed",
        publicKeyHex: rogueEvm.publicKeyUncompressedHex,
      });
      const rogueProof = await signCis8WithEvmKey({
        privateKeyHex: rogueEvm.privateKeyHex,
        concordiumAccount: harness.ownerAcct,
        canonicalBytesHex: rogueCanon,
      });
      req = {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: rogueProof,
        intentSummary: "Rogue agent attempting spoofing under bound owner badge",
        zkpPresentation: validZkp,
        paymentPayload: validPayment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      };
      break;
    }

    case "tampered-agent-card": {
      title = "Tampered Off-Chain Agent Card JSON";
      expectedReasonCode = "CARD_HASH_MISMATCH";
      req = {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Caller presenting secretly modified AgentCard with injected phishing URL",
        zkpPresentation: validZkp,
        paymentPayload: validPayment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText.replace(
          "Aegis402 Protected Risk Agent",
          "Evil Tampered Agent Card",
        ),
      };
      break;
    }

    case "revoked-agent-badge": {
      title = "Revoked CIS-8004 Agent Badge";
      expectedReasonCode = "BADGE_REVOKED";
      req = {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Revoked agent attempting post-revocation API access",
        zkpPresentation: validZkp,
        paymentPayload: validPayment,
        customRecord: {
          ...harness.validRecord,
          status: "Revoked",
          external_reference: null,
          agent_wallet: null,
        },
        customCardRawText: harness.cardRawText,
      };
      break;
    }

    case "invalid-zkp-challenge": {
      title = "Underage ZKP Attribute Presentation";
      expectedReasonCode = "MIN_AGE_NOT_MET";
      req = {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Compliance violation: prover proves age 16 against >=18 statement",
        zkpPresentation: baseEngine.zkpGate.buildDeterministicFixturePresentation({
          policy,
          holderAccount: harness.ownerAcct,
          provesMinAge: 16,
        }),
        paymentPayload: validPayment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      };
      break;
    }

    case "expired-overamount-x402": {
      title = "Expired / Underpaying x402 Sponsored Tx";
      expectedHttpStatus = 402;
      expectedReasonCode = "transaction_expired";
      const expiredPayload = await buildSponsoredCcdPaymentPayload({
        senderAddress: harness.payerAcct.accountAddress,
        senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
        senderNonce: harness.payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: baseEngine.priceMicroCcd,
        network: baseEngine.networkCaip2,
        expiryEpochSeconds: Math.floor(Date.now() / 1000) - 60,
      });
      req = {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: validSummary,
        requestIntent: validIntent,
        zkpPresentation: validZkp,
        paymentPayload: expiredPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      };
      break;
    }

    case "replayed-intent-signature": {
      title = "Replayed / Hijacked Request Intent";
      expectedReasonCode = "INTENT_PAYMENT_MISMATCH";
      // An attacker captures the honest agent's signed intent and pairs it with their own
      // x402 payment to drain the honest agent's velocity and daily caps.
      const attacker = createInMemoryEd25519ConcordiumAccount(55, 50_000_000n, 1n);
      const attackerPayment = await buildSponsoredCcdPaymentPayload({
        senderAddress: attacker.accountAddress,
        senderPrivateKeyHex: attacker.privateKeyHex,
        senderNonce: attacker.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: baseEngine.priceMicroCcd,
        network: baseEngine.networkCaip2,
      });
      req = {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: validSummary,
        requestIntent: validIntent,
        zkpPresentation: validZkp,
        paymentPayload: attackerPayment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      };
      break;
    }
  }

  const decision = await baseEngine.evaluateProtectedRequest(req);
  const blocked = !decision.ok && decision.httpStatus === expectedHttpStatus;
  void encodeBase58(new Uint8Array([1]));

  return {
    attackId,
    title,
    expectedHttpStatus,
    actualHttpStatus: decision.httpStatus,
    expectedReasonCode,
    actualReasonCode: decision.reasonCode,
    errorCode: decision.errorCode,
    blocked,
    detail: decision.detail,
    auditRecordId: decision.auditRecord.recordId,
    testedAtUtc: new Date().toISOString(),
  };
}
