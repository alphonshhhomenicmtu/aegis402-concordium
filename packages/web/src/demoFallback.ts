import type {
  Article12AuditRecord,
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
  cis8004Contract: { index: number; subindex: number; name: string; supportsCis8004: boolean };
  cis8Contract: { index: number; subindex: number; name: string };
}

const DEFAULT_BADGE = "JyP9YMpZiLonUUpnUG9Xc";
const OWNER_ACCOUNT = "3f6d3H8J2v9kPqR7nL4xW8mN2cT5yB1zK9pQ4sV7wX2eR8tY6u";
const SPONSOR_ACCOUNT = "4m9P2kL8vR3nQ7xW5cT1yB6zK4pS9vX2eR5tY8uN3jH7gF1dC";
const PAYER_ACCOUNT = "3a7K9mP2vR5nQ8xW1cT4yB7zK2pS6vX9eR3tY5uN8jH4gF2dB";
const PAY_TO_ACCOUNT = "4x2R8mP5vK9nQ3xW7cT2yB4zK8pS1vX6eR9tY2uN5jH7gF4dA";
const CARD_SHA256 = "8f4e2c9a1b7d6035e8a4f2c19d7b3e5a6c8f0123456789abcdef0123456789ab";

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
  return (
    window.location.hostname.endsWith("github.io") ||
    env?.VITE_STATIC_DEMO === "true"
  );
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
    grpcEndpoint: "grpc.testnet.concordium.com:20000 (client demo)",
    bestBlockHeight: "24,812,490",
    lastFinalizedBlockHeight: "24,812,487",
    genesisBlockHash: "4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796",
    cis8004Contract: {
      index: 12802,
      subindex: 0,
      name: "cis8004_agent_registry",
      supportsCis8004: true,
    },
    cis8Contract: {
      index: 12801,
      subindex: 0,
      name: "cis8_external_key_binding",
    },
  };
}

export function verifyBadgeStatic(tokenAddress: string): BadgeVerificationReport {
  const trimmed = tokenAddress.trim() || DEFAULT_BADGE;
  const isKnownValid = trimmed === DEFAULT_BADGE;
  const now = new Date().toISOString();

  if (isKnownValid) {
    return {
      network: "testnet",
      tokenAddress: trimmed,
      tokenId: "01",
      ownerAccount: OWNER_ACCOUNT,
      agentWallet: PAY_TO_ACCOUNT,
      agentUri: "https://aegis402.concordium.dev/.well-known/agent-card.json",
      onChainHashHex: CARD_SHA256,
      fetchedCardSha256Hex: CARD_SHA256,
      status: "Active",
      badgeValid: true,
      externalReference: {
        kind: "Cis8",
        contractAddress: { index: 12801, subindex: 0 },
        key: {
          namespace: "eip155:1",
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
    tokenId: "00",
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
        message: `Badge '${trimmed}' not found in static demo fixture. Try default Testnet badge ${DEFAULT_BADGE}.`,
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
  const recordId = nextId("art12");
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

export async function runSponsoredFlowStatic(params: {
  tokenAddress: string;
  chain: "evm" | "solana";
  minAge: number;
}) {
  const badge = params.tokenAddress.trim() || DEFAULT_BADGE;
  const challengeId = nextId("zkp");
  const proofDigestHex = await sha256Hex(`${badge}:${params.chain}:${params.minAge}:${challengeId}`);
  const txHash = await sha256Hex(`x402-sponsored:${challengeId}:${params.chain}`);
  const settledAtUtc = new Date().toISOString();
  const intentSummary = `Cross-chain ${params.chain.toUpperCase()} agent x402 API request (minAge=${params.minAge})`;
  const intentNonce = (await sha256Hex(`nonce:${challengeId}`)).slice(0, 32);

  const payment = {
    settled: true,
    mode: "facilitator-verified-simulated" as const,
    network: "concordium:testnet",
    asset: "CCD",
    amountAtomic: "10000",
    payerAccount: PAYER_ACCOUNT,
    payToAccount: PAY_TO_ACCOUNT,
    feeSponsorAccount: SPONSOR_ACCOUNT,
    transactionHash: txHash,
    explorerUrl: `https://testnet.ccdexplorer.io/transactions/${txHash}`,
    settledAtUtc,
  };

  const auditRecord = await appendAuditRecord({
    decision: "ALLOW",
    reasonCode: "ALLOW_SETTLED",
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
      // Static offline demo: no real key signs here, so no signature hex is shown.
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
      tokenId: "01",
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
    reasonCode: "ALLOW_SETTLED",
    detail: `Client-side verified: CIS-8004 <12802,0> + CIS-8 ${params.chain.toUpperCase()} key + ZKP(minAge>=${params.minAge}) + 9-rule @x402/concordium sponsored settlement`,
    payment,
    data: {
      signal: "SOL/USDC Perp Funding Arbitrage +14.2% APY",
      confidence: 0.94,
      zkpPolicySatisfied: `IdStatementBuilder(minAge=${params.minAge})`,
      clientDemoMode: true,
    },
    auditRecordId: auditRecord.recordId,
    requestIntent: auditRecord.actionIntent.requestIntent,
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
    reasonCode: "CIS8_UNBOUND_KEY",
    detail: "Rejected: secp256k1 signature valid, but pubkey is not bound in CIS-8 <12801,0>.",
    chain: "evm",
    badgeValid: false,
    zkpValid: true,
    zkpReason: "SKIPPED_GATE_1",
  },
  "tampered-agent-card": {
    title: "Tampered Agent Card JSON",
    httpStatus: 403,
    reasonCode: "AGENT_CARD_HASH_MISMATCH",
    detail: "Rejected: fetched Agent Card SHA-256 diverges from on-chain CIS-8004 metadata_hash.",
    chain: "evm",
    badgeValid: false,
    zkpValid: true,
    zkpReason: "SKIPPED_GATE_1",
  },
  "revoked-agent-badge": {
    title: "Revoked CIS-8004 Agent Badge",
    httpStatus: 403,
    reasonCode: "CIS8004_BADGE_REVOKED",
    detail: "Rejected: CIS-8004 <12802,0> reports status=Revoked with cleared CIS-8 bindings.",
    chain: "solana",
    badgeValid: false,
    zkpValid: true,
    zkpReason: "SKIPPED_GATE_1",
  },
  "invalid-zkp-challenge": {
    title: "Underage / Replayed ZKP Challenge",
    httpStatus: 403,
    reasonCode: "ZKP_MIN_AGE_NOT_MET",
    detail: "Rejected: Verify & Access IdStatementBuilder(minAge=18) proof failed or challenge replayed.",
    chain: "evm",
    badgeValid: true,
    zkpValid: false,
    zkpReason: "MIN_AGE_NOT_MET",
  },
  "expired-overamount-x402": {
    title: "Expired / Tampered x402 Sponsored Payload",
    httpStatus: 402,
    reasonCode: "X402_RULE6_EXPIRED_OR_AMOUNT_MISMATCH",
    detail: "Rejected: ExactConcordiumScheme 9-rule facilitator failed Rule 5/6 (expired nonce or under-amount).",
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
      tokenAddress: DEFAULT_BADGE,
      tokenId: "01",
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

export function exportStaticAuditBundle(): void {
  const chronological = [...staticLedger].reverse();
  const payload = {
    schema: "aegis402-eu-ai-act-art12-bundle/v1",
    exportedAtUtc: new Date().toISOString(),
    mode: "client-static-demo",
    genesisHash: GENESIS_PREV_HASH,
    headHash: auditHeadHash,
    chainIntegrity: {
      valid: true,
      checkedCount: chronological.length,
      genesisHash: GENESIS_PREV_HASH,
      headHash: auditHeadHash,
      firstSeq: chronological[0]?.seq ?? null,
      lastSeq: chronological[chronological.length - 1]?.seq ?? null,
    },
    recordCount: chronological.length,
    totalRecords: chronological.length,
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
