import type { ConcordiumNetworkId } from "./constants.js";

export type ExternalChainKind = "evm" | "solana";

export type Cis8KeyType = "secp256k1-compressed" | "secp256k1-uncompressed" | "ed25519";

export type Cis8ProofScheme = "ethereum-personal-sign" | "solana-ed25519";

/**
 * Deterministic institutional rejection taxonomy across x402, ZK-ID, and circuit breakers.
 */
export type AegisErrorCode =
  | "ERR_REPLAY"
  | "ERR_EXPIRED"
  | "ERR_JURISDICTION_BLOCKED"
  | "ERR_UNDERAGE"
  | "ERR_CAP_EXCEEDED"
  | "ERR_INVALID_PROOF"
  | "UNTRUSTED_ZKP_SIGNER"
  | "ERR_MALFORMED_HEADER"
  | "ERR_PAYMENT_INVALID"
  | "ERR_IDENTITY_UNVERIFIED"
  | "ERR_INTENT_INVALID"
  | "ERR_PAYMENT_REQUIRED";

export interface Cis8ExternalKey {
  namespace: string;
  key_type: Cis8KeyType;
  public_key_hex: string;
}

export interface Cis8KeyBindingProof {
  chain: ExternalChainKind;
  address: string;
  concordiumAccount: string;
  externalKey: Cis8ExternalKey;
  proof: {
    scheme: Cis8ProofScheme;
    signature_hex: string;
  };
  canonicalBytesHex: string;
}

export interface BadgeCheckIssue {
  severity: "error" | "warning";
  field: string;
  message: string;
  expected?: string;
  actual?: string;
}

export interface BadgeVerificationReport {
  network: ConcordiumNetworkId;
  tokenAddress: string;
  tokenId?: string;
  ownerAccount?: string;
  agentWallet?: string | null;
  agentUri?: string | null;
  onChainHashHex?: string | null;
  fetchedCardSha256Hex?: string | null;
  status: string;
  badgeValid: boolean;
  externalReference?: {
    kind: "Cis8";
    contractAddress?: { index: number; subindex: number };
    key: {
      namespace: string;
      key_type: string;
      public_key_hex: string;
    };
  } | null;
  checks: {
    onChainAgentFound: boolean;
    statusActive: boolean;
    hasAgentUri: boolean;
    cardFetched: boolean;
    hashMatchesOnChain: boolean;
    badgePresent: boolean;
    badgeWellFormed: boolean;
  };
  issues: BadgeCheckIssue[];
  sourceMode: "live-concordium-mcp" | "live-grpc-node" | "custom-fixture";
  checkedAtUtc: string;
}

export interface ZkpChallengeBinding {
  sessionId?: string;
  resourcePath?: string;
  agentAddress?: string;
  expectedHolderAccount?: string;
}

export interface ZkpChallengePolicy {
  challengeId: string;
  challengeHex: string;
  minAge: number;
  requireEuResidency: boolean;
  allowedJurisdictions?: string[];
  blockedJurisdictions?: string[];
  bindingContext?: ZkpChallengeBinding;
  contextHashHex?: string;
  issuedAtUtc: string;
  expiresAtUtc: string;
  statementJson: unknown[];
}

export interface ZkpPresentationSubmission {
  challengeId: string;
  challengeHex: string;
  holderAccount: string;
  credentialId: string;
  provesMinAge: number;
  provesEuResidency: boolean;
  countryOfResidence?: string;
  nationality?: string;
  sessionId?: string;
  resourcePath?: string;
  agentAddress?: string;
  network: ConcordiumNetworkId;
  issuerId: string;
  presentationDigestHex: string;
  signatureHex?: string;
  signerPublicKeyHex?: string;
  mode: "wallet-zkp" | "deterministic-verifier-fixture";
}

export type ZkpReasonCode =
  | "VERIFIED"
  | "CHALLENGE_UNKNOWN"
  | "CHALLENGE_EXPIRED"
  | "CHALLENGE_REPLAYED"
  | "CHALLENGE_MISMATCH"
  | "MIN_AGE_NOT_MET"
  | "EU_RESIDENCY_NOT_MET"
  | "INVALID_HOLDER_ACCOUNT"
  | "STATEMENT_INVALID"
  | "ERR_JURISDICTION_BLOCKED"
  | "ERR_REPLAY"
  | "ERR_INVALID_PROOF"
  | "UNTRUSTED_ZKP_SIGNER"
  | "ERR_UNDERAGE"
  | "ERR_EXPIRED";

export interface ZkpVerificationResult {
  valid: boolean;
  reasonCode: ZkpReasonCode;
  errorCode?: AegisErrorCode;
  detail: string;
  verifiedAtUtc: string;
  statementValid: boolean;
  proofDigestHex?: string;
  /** `simulated-fixture` is a labeled test claim. `wallet-zkp` is a signature over the bound context. */
  attestation?: "simulated-fixture" | "wallet-zkp";
}

export interface X402SponsoredPaymentReceipt {
  settled: boolean;
  mode: "live-testnet-bft" | "facilitator-verified-simulated";
  network: string;
  asset: string;
  amountAtomic: string;
  payerAccount: string;
  payToAccount: string;
  feeSponsorAccount: string;
  transactionHash?: string;
  explorerUrl?: string;
  errorReason?: string;
  errorCode?: AegisErrorCode;
  settledAtUtc: string;
}

export interface Article12AuditRecord {
  /** Monotonic 1-based sequence number within an append-only hash-chained ledger (0 when unchained). */
  seq: number;
  /** SHA-256 hex digest of the preceding record, or 64 zero hex chars (genesis) for seq === 1. */
  prevHash: string;
  recordId: string;
  schema: "aegis402-eu-ai-act-art12/v1";
  regulatoryBasis: string;
  timestampUtc: string;
  decision: "ALLOW" | "DENY";
  reasonCode: string;
  errorCode?: AegisErrorCode;
  network: ConcordiumNetworkId;
  resourcePath: string;
  actionIntent: {
    chain: ExternalChainKind;
    agentAddress: string;
    intentSummary: string;
    /** SHA-256 of intentSummary. Compare with requestIntent.intentSummarySha256Hex. */
    intentSummarySha256Hex: string;
    /** Per-request intent signature. Present only when the client sent a signed intent. */
    intentSignatureHex?: string;
    /** Static CIS-8 key-binding signature (registration proof). It does not authorize a request. */
    cis8BindingSignatureHex?: string;
    requestIntent: Article12RequestIntentEvidence;
  };
  identityAnchor: {
    tokenAddress: string;
    tokenId?: string;
    ownerAccount?: string;
    badgeValid: boolean;
    cis8Namespace?: string;
    cis8PublicKeyHex?: string;
  };
  zkpCompliance: {
    challengeId: string;
    minAgeRequired: number;
    valid: boolean;
    reasonCode: string;
    proofDigestHex?: string;
  };
  x402Settlement: X402SponsoredPaymentReceipt | null;
  recordSha256Hex: string;
}

export interface Article12ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  genesisHash: string;
  headHash: string;
  firstSeq: number | null;
  lastSeq: number | null;
  brokenAtIndex?: number;
  brokenAtSeq?: number;
  reason?: string;
}

export interface Article12FieldMappingEntry {
  articleClause: string;
  requirement: string;
  recordFields: readonly string[];
}

export interface Article12RequestIntentEvidence {
  /** VERIFIED: signature and every binding checked. REJECTED: presented but failed. NOT_PRESENTED: no intent. NOT_EVALUATED: request denied before the intent gate. */
  status: "VERIFIED" | "REJECTED" | "NOT_PRESENTED" | "NOT_EVALUATED";
  reasonCode: string;
  /** True only when the agent's signature covers intentSummarySha256Hex. */
  intentSummarySigned: boolean;
  scheme?: Cis8ProofScheme;
  nonce?: string;
  issuedAtUtc?: string;
  expiresAtUtc?: string;
  payloadSha256Hex?: string;
}

export type BreakerAttackId =
  | "rogue-unbound-key"
  | "tampered-agent-card"
  | "revoked-agent-badge"
  | "invalid-zkp-challenge"
  | "expired-overamount-x402"
  | "replayed-intent-signature";

export interface BreakerScenarioResult {
  attackId: BreakerAttackId;
  title: string;
  expectedHttpStatus: number;
  actualHttpStatus: number;
  expectedReasonCode: string;
  actualReasonCode: string;
  errorCode?: AegisErrorCode;
  blocked: boolean;
  detail: string;
  auditRecordId: string;
  testedAtUtc: string;
}
