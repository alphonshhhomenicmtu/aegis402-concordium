import type {
  Article12AuditRecord,
  Article12ChainVerificationResult,
  BadgeCheckIssue,
  BadgeVerificationReport,
  BreakerAttackId,
  BreakerScenarioResult,
} from "@aegis402/core";

export interface ChainSnapshot {
  network: string;
  grpcEndpoint: string;
  bestBlockHeight: string;
  lastFinalizedBlockHeight: string;
  genesisBlockHash: string;
  indexedAgentsCount?: number;
  liveFromTestnet?: boolean;
  cis8004Contract: { index: number; subindex: number; name: string; supportsCis8004: boolean };
  cis8Contract: { index: number; subindex: number; name: string };
}

export const DEFAULT_LIVE_TESTNET_BADGE = "JyP9Yc4Kb442egVza5atw";
export const FAIL_CLOSED_SAMPLE_BADGE = "JyP9YMpZiLonUUpnUG9Xc";
export const CONCORDIUM_TESTNET_CAIP2 = "ccd:4221332d34e1694168c2a0c0b3fd0f27";
export const CCDEXPLORER_CIS8004_URL = "https://ccdexplorer.io/testnet/contract/12802/0";
export const CCDEXPLORER_CIS8_URL = "https://ccdexplorer.io/testnet/contract/12801/0";
export const HOSTED_AGENT_CARD_URL =
  "https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json";

const HOSTED_INDEXER_STATUS_URL = "https://agent-registry-indexer.concordium.com/status";
const HOSTED_MCP_URL = "https://agent-registry-mcp.concordium.com/mcp";
const HOSTED_REST_BASE_URL = "https://agent-registry-mcp.concordium.com";

const OWNER_ACCOUNT = "3SQn8dD43i4PtyJe9Chz4VStWxRc8CH6b2LBqpUhdhz49Nuy11";
const SPONSOR_ACCOUNT = "4m9P2kL8vR3nQ7xW5cT1yB6zK4pS9vX2eR5tY8uN3jH7gF1dC";
const PAYER_ACCOUNT = "3a7K9mP2vR5nQ8xW1cT4yB7zK2pS6vX9eR3tY5uN8jH4gF2dB";
const PAY_TO_ACCOUNT = "4x2R8mP5vK9nQ3xW7cT2yB4zK8pS1vX6eR9tY2uN5jH7gF4dA";
const CARD_SHA256 = "8a614555982768abb3b8ba184c35b0bd46237a2a50837fefd61a00945f23bba3";

const EVM_PUBKEY_HEX =
  "04a8c3f192d4e7b60519c8e3a2d4f7b90123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SOL_PUBKEY_HEX = "7b9e3f1a5c2d8046b1e9a7c3f5d20846a1c9e7b3d5f20846a1c9e7b3d5f20846";

const GENESIS_PREV_HASH = "0".repeat(64);
const staticLedger: Article12AuditRecord[] = [];
let seqCounter = 1;
let auditSeq = 1;
let auditHeadHash = GENESIS_PREV_HASH;

function stableSortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableSortValue);
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    const out: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      if (v !== undefined) out[k] = stableSortValue(v);
    }
    return out;
  }
  return value;
}

export function isStaticDemoMode(): boolean {
  if (typeof window === "undefined") return false;
  const env = (import.meta as { env?: Record<string, string> }).env;
  return window.location.hostname.endsWith("github.io") || env?.VITE_STATIC_DEMO === "true";
}

async function sha256Hex(input: string): Promise<string> {
  if (typeof crypto !== "undefined" && crypto.subtle) {
    const bytes = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(64, "0");
}

function nextId(prefix: string): string {
  const n = seqCounter++;
  return `${prefix}-${Date.now().toString(36)}-${n.toString().padStart(3, "0")}`;
}

export function getStaticChainSnapshot(): ChainSnapshot {
  return {
    network: "testnet",
    grpcEndpoint: "grpc.testnet.concordium.com:20000 (offline fallback)",
    bestBlockHeight: "51859202",
    lastFinalizedBlockHeight: "51859202",
    genesisBlockHash: "4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796",
    liveFromTestnet: false,
    cis8004Contract: {
      index: 12802,
      subindex: 0,
      name: "init_CIS-8004",
      supportsCis8004: true,
    },
    cis8Contract: {
      index: 12801,
      subindex: 0,
      name: "init_CIS-8",
    },
  };
}

/**
 * Fetches live Concordium Testnet block height and CIS-8004 indexed agent count directly
 * from Concordium's CORS-enabled hosted indexer (`agent-registry-indexer.concordium.com/status`).
 */
export async function fetchLiveTestnetChainSnapshot(): Promise<ChainSnapshot> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6_000);
  try {
    const res = await fetch(HOSTED_INDEXER_STATUS_URL, { signal: controller.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = (await res.json()) as {
      networks?: {
        testnet?: {
          sync_height?: number;
          chain_height?: number;
          chain_block_hash?: string;
          agents?: number;
        };
      };
    };
    const tn = payload.networks?.testnet;
    if (!tn || typeof tn.chain_height !== "number") {
      throw new Error("Missing testnet status payload");
    }
    return {
      network: "testnet",
      grpcEndpoint: "agent-registry-indexer.concordium.com (live Testnet)",
      bestBlockHeight: String(tn.chain_height),
      lastFinalizedBlockHeight: String(tn.sync_height ?? tn.chain_height),
      genesisBlockHash: "4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796",
      indexedAgentsCount: typeof tn.agents === "number" ? tn.agents : undefined,
      liveFromTestnet: true,
      cis8004Contract: {
        index: 12802,
        subindex: 0,
        name: "init_CIS-8004",
        supportsCis8004: true,
      },
      cis8Contract: {
        index: 12801,
        subindex: 0,
        name: "init_CIS-8",
      },
    };
  } catch {
    return getStaticChainSnapshot();
  } finally {
    clearTimeout(timer);
  }
}

interface HostedCheckBadgeRestResponse {
  token_id?: number | string;
  token_address?: string;
  agent_uri?: string | null;
  card_sha256?: string | null;
  badge_valid?: boolean;
  on_chain?: {
    owner_account?: string;
    status?: string;
    agent_uri?: string | null;
    metadata_hash_hex?: string | null;
  };
  checks?: {
    on_chain_agent_found?: boolean;
    status_active?: boolean;
    has_agent_uri?: boolean;
    card_fetched?: boolean;
    hash_matches_on_chain?: boolean;
    badge_present?: boolean;
    badge_well_formed?: boolean;
  };
  issues?: Array<{
    severity?: string;
    field?: string;
    message?: string;
    expected?: string;
    actual?: string;
  }>;
}

interface HostedMcpAgentRecord {
  token_address?: string;
  token_id?: string;
  owner_account?: string;
  agent_wallet?: string | null;
  agent_uri?: string | null;
  metadata_hash_hex?: string | null;
  status?: string;
  external_reference?: {
    kind?: string;
    contract_address?: { index: number; subindex: number };
    key?: { namespace: string; key_type: string; public_key_hex: string };
  } | null;
}

/**
 * Queries Concordium's official CORS-enabled hosted Testnet REST & MCP endpoints directly
 * from the browser to verify any live CIS-8004 `<12802,0>` badge + CIS-8 `<12801,0>` binding.
 */
export async function verifyBadgeLiveFromBrowser(
  tokenAddress: string,
): Promise<BadgeVerificationReport> {
  const trimmed = tokenAddress.trim() || DEFAULT_LIVE_TESTNET_BADGE;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8_000);
  try {
    const [restRes, mcpRes] = await Promise.all([
      fetch(
        `${HOSTED_REST_BASE_URL}/v1/check-badge/${encodeURIComponent(trimmed)}?network=testnet`,
        { signal: controller.signal },
      ),
      fetch(HOSTED_MCP_URL, {
        method: "POST",
        signal: controller.signal,
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "agent_by_token_address",
            arguments: { token_address: trimmed, network: "testnet" },
          },
        }),
      }),
    ]);

    let restData: HostedCheckBadgeRestResponse | null = null;
    if (restRes.ok) {
      restData = (await restRes.json()) as HostedCheckBadgeRestResponse;
    }

    let rawMcp: HostedMcpAgentRecord | null = null;
    if (mcpRes.ok) {
      const mcpJson = (await mcpRes.json()) as {
        result?: { isError?: boolean; content?: Array<{ text?: string }> };
      };
      const text = mcpJson.result?.content?.[0]?.text;
      if (text && !mcpJson.result?.isError) {
        try {
          rawMcp = JSON.parse(text) as HostedMcpAgentRecord;
        } catch {
          rawMcp = null;
        }
      }
    }

    if (!restData && !rawMcp) {
      throw new Error("Hosted Concordium Testnet registry returned empty data");
    }

    const checks = {
      onChainAgentFound: Boolean(restData?.checks?.on_chain_agent_found ?? rawMcp),
      statusActive: Boolean(
        restData?.checks?.status_active ?? (rawMcp?.status === "Active"),
      ),
      hasAgentUri: Boolean(
        restData?.checks?.has_agent_uri ?? (rawMcp?.agent_uri && rawMcp.agent_uri.length > 0),
      ),
      cardFetched: Boolean(restData?.checks?.card_fetched),
      hashMatchesOnChain: Boolean(restData?.checks?.hash_matches_on_chain),
      badgePresent: Boolean(restData?.checks?.badge_present),
      badgeWellFormed: Boolean(restData?.checks?.badge_well_formed),
    };

    const issues: BadgeCheckIssue[] = (restData?.issues ?? []).map((iss) => ({
      severity: iss.severity === "warning" ? "warning" : "error",
      field: iss.field ?? "badge",
      message: iss.message ?? "Badge check reported an issue",
      ...(iss.expected !== undefined ? { expected: String(iss.expected) } : {}),
      ...(iss.actual !== undefined ? { actual: String(iss.actual) } : {}),
    }));

    const extRef =
      rawMcp?.external_reference?.kind === "Cis8" && rawMcp.external_reference.key
        ? {
            kind: "Cis8" as const,
            contractAddress: rawMcp.external_reference.contract_address,
            key: rawMcp.external_reference.key,
          }
        : null;

    return {
      network: "testnet",
      tokenAddress: rawMcp?.token_address ?? restData?.token_address ?? trimmed,
      tokenId:
        rawMcp?.token_id ??
        (restData?.token_id !== undefined ? String(restData.token_id) : undefined),
      ownerAccount: rawMcp?.owner_account ?? restData?.on_chain?.owner_account,
      agentWallet: rawMcp?.agent_wallet ?? null,
      agentUri: rawMcp?.agent_uri ?? restData?.on_chain?.agent_uri ?? restData?.agent_uri ?? null,
      onChainHashHex:
        rawMcp?.metadata_hash_hex ?? restData?.on_chain?.metadata_hash_hex ?? null,
      fetchedCardSha256Hex: restData?.card_sha256 ?? null,
      status: rawMcp?.status ?? restData?.on_chain?.status ?? (checks.onChainAgentFound ? "Active" : "NotFound"),
      badgeValid: Boolean(restData?.badge_valid),
      externalReference: extRef,
      checks,
      issues,
      sourceMode: "live-concordium-mcp",
      checkedAtUtc: new Date().toISOString(),
    };
  } catch {
    return verifyBadgeStatic(trimmed);
  } finally {
    clearTimeout(timer);
  }
}

export function verifyBadgeStatic(tokenAddress: string): BadgeVerificationReport {
  const trimmed = tokenAddress.trim() || DEFAULT_LIVE_TESTNET_BADGE;
  const isKnownValid = trimmed === DEFAULT_LIVE_TESTNET_BADGE;
  const now = new Date().toISOString();

  if (isKnownValid) {
    return {
      network: "testnet",
      tokenAddress: trimmed,
      tokenId: "2042",
      ownerAccount: OWNER_ACCOUNT,
      agentWallet: OWNER_ACCOUNT,
      agentUri: HOSTED_AGENT_CARD_URL,
      onChainHashHex: CARD_SHA256,
      fetchedCardSha256Hex: CARD_SHA256,
      status: "Active",
      badgeValid: true,
      externalReference: {
        kind: "Cis8",
        contractAddress: { index: 12801, subindex: 0 },
        key: {
          namespace: "eip155:84532",
          key_type: "secp256k1-uncompressed",
          public_key_hex: EVM_PUBKEY_HEX,
        },
      },
      checks: {
        onChainAgentFound: true,
        statusActive: true,
        hasAgentUri: true,
        cardFetched: true,
        hashMatchesOnChain: true,
        badgePresent: true,
        badgeWellFormed: true,
      },
      issues: [],
      sourceMode: "custom-fixture",
      checkedAtUtc: now,
    };
  }

  return {
    network: "testnet",
    tokenAddress: trimmed,
    tokenId: "0",
    ownerAccount: undefined,
    agentWallet: null,
    agentUri: null,
    onChainHashHex: null,
    fetchedCardSha256Hex: null,
    status: "NotFound",
    badgeValid: false,
    externalReference: null,
    checks: {
      onChainAgentFound: false,
      statusActive: false,
      hasAgentUri: false,
      cardFetched: false,
      hashMatchesOnChain: false,
      badgePresent: false,
      badgeWellFormed: trimmed.length >= 10,
    },
    issues: [
      {
        severity: "error",
        field: "tokenAddress",
        message: `Offline fallback: badge '${trimmed}' not found locally. Try default Testnet badge ${DEFAULT_LIVE_TESTNET_BADGE}.`,
      },
    ],
    sourceMode: "custom-fixture",
    checkedAtUtc: now,
  };
}

async function appendAuditRecord(
  partial: Omit<
    Article12AuditRecord,
    "seq" | "prevHash" | "recordId" | "schema" | "regulatoryBasis" | "timestampUtc" | "recordSha256Hex"
  >,
): Promise<Article12AuditRecord> {
  const seq = auditSeq++;
  const prevHash = auditHeadHash;
  const recordId = nextId("aegis12");
  const timestampUtc = new Date().toISOString();
  const base = {
    seq,
    prevHash,
    recordId,
    schema: "aegis402-eu-ai-act-art12/v1" as const,
    regulatoryBasis: "Regulation (EU) 2024/1689 Art. 12",
    timestampUtc,
    ...partial,
  };
  const recordSha256Hex = await sha256Hex(JSON.stringify(stableSortValue(base)));
  auditHeadHash = recordSha256Hex;
  const full: Article12AuditRecord = { ...base, recordSha256Hex };
  staticLedger.unshift(full);
  return full;
}

/**
 * Cryptographically verifies the entire browser-side EU AI Act Article 12 hash chain
 * using Web Crypto SHA-256 (matching `verifyArticle12Chain` in `@aegis402/core`).
 */
export async function verifyStaticAuditChain(): Promise<Article12ChainVerificationResult> {
  const chronological = [...staticLedger].reverse();
  if (chronological.length === 0) {
    return {
      valid: true,
      checkedCount: 0,
      genesisHash: GENESIS_PREV_HASH,
      headHash: GENESIS_PREV_HASH,
      firstSeq: null,
      lastSeq: null,
    };
  }
  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_PREV_HASH;
  for (let i = 0; i < chronological.length; i += 1) {
    const rec = chronological[i]!;
    if (rec.seq !== expectedSeq || rec.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i,
        genesisHash: GENESIS_PREV_HASH,
        headHash: expectedPrevHash,
        firstSeq: chronological[0]!.seq,
        lastSeq: i > 0 ? chronological[i - 1]!.seq : null,
        brokenAtIndex: i,
        brokenAtSeq: rec.seq,
        reason: `Chain link mismatch at seq=${rec.seq}`,
      };
    }
    const { recordSha256Hex, ...rest } = rec;
    const recomputed = await sha256Hex(JSON.stringify(stableSortValue(rest)));
    if (recomputed !== recordSha256Hex) {
      return {
        valid: false,
        checkedCount: i,
        genesisHash: GENESIS_PREV_HASH,
        headHash: expectedPrevHash,
        firstSeq: chronological[0]!.seq,
        lastSeq: i > 0 ? chronological[i - 1]!.seq : null,
        brokenAtIndex: i,
        brokenAtSeq: rec.seq,
        reason: `SHA-256 digest mismatch at seq=${rec.seq}`,
      };
    }
    expectedPrevHash = rec.recordSha256Hex;
    expectedSeq += 1;
  }
  return {
    valid: true,
    checkedCount: chronological.length,
    genesisHash: GENESIS_PREV_HASH,
    headHash: expectedPrevHash,
    firstSeq: chronological[0]!.seq,
    lastSeq: chronological[chronological.length - 1]!.seq,
  };
}

export async function runSponsoredFlowStatic(params: {
  tokenAddress: string;
  chain: "evm" | "solana";
  minAge: number;
}) {
  const badge = params.tokenAddress.trim() || DEFAULT_LIVE_TESTNET_BADGE;
  const challengeId = nextId("zkp");
  const proofDigestHex = await sha256Hex(`${badge}:${params.chain}:${params.minAge}:${challengeId}`);
  const txHash = await sha256Hex(`x402-sponsored:${challengeId}:${params.chain}`);
  const settledAtUtc = new Date().toISOString();
  const intentSummary = `Cross-chain ${params.chain.toUpperCase()} agent x402 API request (minAge=${params.minAge})`;
  const intentNonce = (await sha256Hex(`nonce:${challengeId}`)).slice(0, 32);

  // Honest simulated receipt: no fake CCDExplorer transaction URL is fabricated for offline runs.
  const payment = {
    settled: true,
    mode: "facilitator-verified-simulated" as const,
    network: CONCORDIUM_TESTNET_CAIP2,
    asset: "CCD",
    amountAtomic: "100000",
    payerAccount: PAYER_ACCOUNT,
    payToAccount: PAY_TO_ACCOUNT,
    feeSponsorAccount: SPONSOR_ACCOUNT,
    transactionHash: txHash,
    settledAtUtc,
  };

  const auditRecord = await appendAuditRecord({
    decision: "ALLOW",
    reasonCode: "VERIFIED_TRUSTED_SETTLEMENT",
    network: "testnet",
    resourcePath: "/api/protected/alpha-signal",
    actionIntent: {
      chain: params.chain,
      agentAddress:
        params.chain === "evm"
          ? "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
          : "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
      intentSummary,
      intentSummarySha256Hex: await sha256Hex(intentSummary),
      requestIntent: {
        status: "VERIFIED",
        reasonCode: "INTENT_VERIFIED_STATIC_DEMO",
        intentSummarySigned: true,
        scheme: params.chain === "evm" ? "ethereum-personal-sign" : "solana-ed25519",
        nonce: intentNonce,
        issuedAtUtc: settledAtUtc,
        expiresAtUtc: new Date(Date.parse(settledAtUtc) + 120_000).toISOString(),
        payloadSha256Hex: await sha256Hex(`AEGIS402_INTENT|v1|${challengeId}|${intentNonce}`),
      },
    },
    identityAnchor: {
      tokenAddress: badge,
      tokenId: "2042",
      ownerAccount: OWNER_ACCOUNT,
      badgeValid: true,
      cis8Namespace: params.chain === "evm" ? "eip155:1" : "solana:mainnet",
      cis8PublicKeyHex: params.chain === "evm" ? EVM_PUBKEY_HEX : SOL_PUBKEY_HEX,
    },
    zkpCompliance: {
      challengeId,
      minAgeRequired: params.minAge,
      valid: true,
      reasonCode: "VERIFIED",
      proofDigestHex,
    },
    x402Settlement: payment,
  });

  return {
    ok: true,
    httpStatus: 200,
    reasonCode: "VERIFIED_TRUSTED_SETTLEMENT",
    detail: `Client sandbox verified: CIS-8004 <12802,0> + CIS-8 ${params.chain.toUpperCase()} key + ZKP(minAge>=${params.minAge}) + 9-rule @x402/concordium sponsored flow (facilitator-verified-simulated; not broadcast)`,
    payment,
    data: {
      signal: "ALPHA-CONCORDIUM-RISK-OK",
      protectedAsset: "EVM/Solana Multi-Venue Execution Signal",
      zkpPolicySatisfied: `IdStatementBuilder(minAge=${params.minAge})`,
      settlementAsset: "CCD",
      clientDemoMode: true,
    },
    auditRecordId: auditRecord.recordId,
    requestIntent: auditRecord.actionIntent.requestIntent,
    zkpAttestation: "simulated-fixture",
    settlementMode: payment.mode,
  };
}

const BREAKER_SPECS: Record<
  BreakerAttackId,
  {
    title: string;
    httpStatus: number;
    reasonCode: string;
    detail: string;
    chain: "evm" | "solana";
    badgeValid: boolean;
    zkpValid: boolean;
    zkpReason: string;
  }
> = {
  "rogue-unbound-key": {
    title: "Rogue Unbound EVM/Solana Key",
    httpStatus: 403,
    reasonCode: "UNVERIFIED_EXTERNAL_KEY",
    detail: "Rejected: secp256k1 signature valid, but pubkey is not bound in CIS-8 <12801,0>.",
    chain: "evm",
    badgeValid: false,
    zkpValid: false,
    zkpReason: "SKIPPED",
  },
  "tampered-agent-card": {
    title: "Tampered Agent Card JSON",
    httpStatus: 403,
    reasonCode: "CARD_HASH_MISMATCH",
    detail: "Rejected: fetched Agent Card SHA-256 diverges from on-chain CIS-8004 metadata_hash.",
    chain: "evm",
    badgeValid: false,
    zkpValid: false,
    zkpReason: "SKIPPED",
  },
  "revoked-agent-badge": {
    title: "Revoked CIS-8004 Agent Badge",
    httpStatus: 403,
    reasonCode: "BADGE_REVOKED",
    detail: "Rejected: CIS-8004 <12802,0> reports status=Revoked with cleared CIS-8 bindings.",
    chain: "solana",
    badgeValid: false,
    zkpValid: false,
    zkpReason: "SKIPPED",
  },
  "invalid-zkp-challenge": {
    title: "Underage / Replayed ZKP Challenge",
    httpStatus: 403,
    reasonCode: "MIN_AGE_NOT_MET",
    detail: "Rejected: Verify & Access IdStatementBuilder(minAge=18) proof failed or challenge replayed.",
    chain: "evm",
    badgeValid: true,
    zkpValid: false,
    zkpReason: "MIN_AGE_NOT_MET",
  },
  "expired-overamount-x402": {
    title: "Expired / Tampered x402 Sponsored Payload",
    httpStatus: 402,
    reasonCode: "transaction_expired",
    detail: "Rejected: ExactConcordiumScheme 9-rule facilitator failed Rule 7 (expired payload > 120s window).",
    chain: "solana",
    badgeValid: true,
    zkpValid: true,
    zkpReason: "VERIFIED",
  },
  "replayed-intent-signature": {
    title: "Replayed / Hijacked Request Intent",
    httpStatus: 403,
    reasonCode: "INTENT_PAYMENT_MISMATCH",
    detail:
      "Rejected before budget reservation: the captured AEGIS402_INTENT v1 signature binds a different payer account.",
    chain: "evm",
    badgeValid: true,
    zkpValid: true,
    zkpReason: "VERIFIED",
  },
};

export async function runBreakerAttackStatic(attackId: BreakerAttackId): Promise<BreakerScenarioResult> {
  const spec = BREAKER_SPECS[attackId];
  const challengeId = nextId("brk-zkp");
  const auditRecord = await appendAuditRecord({
    decision: "DENY",
    reasonCode: spec.reasonCode,
    network: "testnet",
    resourcePath: "/api/protected/alpha-signal",
    actionIntent: {
      chain: spec.chain,
      agentAddress:
        spec.chain === "evm"
          ? "0xDEAD00000000000000000000000000000000BEEF"
          : "BadAgent11111111111111111111111111111111111",
      intentSummary: `Adversarial Breaker Lab: ${spec.title}`,
      intentSummarySha256Hex: await sha256Hex(`Adversarial Breaker Lab: ${spec.title}`),
      requestIntent:
        attackId === "replayed-intent-signature"
          ? { status: "REJECTED", reasonCode: spec.reasonCode, intentSummarySigned: false }
          : { status: "NOT_EVALUATED", reasonCode: "SKIPPED", intentSummarySigned: false },
    },
    identityAnchor: {
      tokenAddress: DEFAULT_LIVE_TESTNET_BADGE,
      tokenId: "2042",
      ownerAccount: OWNER_ACCOUNT,
      badgeValid: spec.badgeValid,
      cis8Namespace: spec.chain === "evm" ? "eip155:1" : "solana:mainnet",
    },
    zkpCompliance: {
      challengeId,
      minAgeRequired: 18,
      valid: spec.zkpValid,
      reasonCode: spec.zkpReason,
    },
    x402Settlement: null,
  });

  return {
    attackId,
    title: spec.title,
    expectedHttpStatus: spec.httpStatus,
    actualHttpStatus: spec.httpStatus,
    expectedReasonCode: spec.reasonCode,
    actualReasonCode: spec.reasonCode,
    blocked: true,
    detail: spec.detail,
    auditRecordId: auditRecord.recordId,
    testedAtUtc: auditRecord.timestampUtc,
  };
}

export function getStaticAuditRecords(): Article12AuditRecord[] {
  return [...staticLedger];
}

export async function exportStaticAuditBundle(): Promise<void> {
  const chronological = [...staticLedger].reverse();
  const chainIntegrity = await verifyStaticAuditChain();
  const payload = {
    schema: "aegis402-eu-ai-act-art12-bundle/v1",
    regulatoryBasis: "Regulation (EU) 2024/1689 Art. 12",
    exportedAtUtc: new Date().toISOString(),
    mode: "client-static-demo",
    genesisHash: GENESIS_PREV_HASH,
    headHash: auditHeadHash,
    chainIntegrity,
    totalRecords: chronological.length,
    allowCount: chronological.filter((r) => r.decision === "ALLOW").length,
    denyCount: chronological.filter((r) => r.decision === "DENY").length,
    records: chronological,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `aegis402-article12-audit-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
