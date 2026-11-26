import type { ConcordiumNetworkId } from "./constants.js";

export type ExternalChainKind = "evm" | "solana";

export type Cis8KeyType = "secp256k1-compressed" | "secp256k1-uncompressed" | "ed25519";

export type Cis8ProofScheme = "ethereum-personal-sign" | "solana-ed25519";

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

export interface ZkpChallengePolicy {
  challengeId: string;
  challengeHex: string;
  minAge: number;
  requireEuResidency: boolean;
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
  network: ConcordiumNetworkId;
  issuerId: string;
  presentationDigestHex: string;
  signatureHex?: string;
  mode: "wallet-zkp" | "deterministic-verifier-fixture";
}

export interface ZkpVerificationResult {
  valid: boolean;
  reasonCode:
    | "VERIFIED"
    | "CHALLENGE_UNKNOWN"
    | "CHALLENGE_EXPIRED"
    | "CHALLENGE_REPLAYED"
    | "CHALLENGE_MISMATCH"
    | "MIN_AGE_NOT_MET"
    | "EU_RESIDENCY_NOT_MET"
    | "INVALID_HOLDER_ACCOUNT"
    | "STATEMENT_INVALID";
  detail: string;
  verifiedAtUtc: string;
  statementValid: boolean;
  proofDigestHex?: string;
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
  settledAtUtc: string;
}

export interface Article12AuditRecord {
  recordId: string;
  schema: "aegis402-eu-ai-act-art12/v1";
  regulatoryBasis: string;
  timestampUtc: string;
  decision: "ALLOW" | "DENY";
  reasonCode: string;
  network: ConcordiumNetworkId;
  resourcePath: string;
  actionIntent: {
    chain: ExternalChainKind;
    agentAddress: string;
    intentSummary: string;
    intentSignatureHex?: string;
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

export type BreakerAttackId =
  | "rogue-unbound-key"
  | "tampered-agent-card"
  | "revoked-agent-badge"
  | "invalid-zkp-challenge"
  | "expired-overamount-x402";

export interface BreakerScenarioResult {
  attackId: BreakerAttackId;
  title: string;
  expectedHttpStatus: number;
  actualHttpStatus: number;
  expectedReasonCode: string;
  actualReasonCode: string;
  blocked: boolean;
  detail: string;
  auditRecordId: string;
  testedAtUtc: string;
}
