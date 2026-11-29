import crypto from "node:crypto";
import { EU_AI_ACT_ARTICLE_REF, type ConcordiumNetworkId } from "../constants.js";
import type {
  AegisErrorCode,
  Article12AuditRecord,
  Article12RequestIntentEvidence,
  ExternalChainKind,
  X402SponsoredPaymentReceipt,
} from "../types.js";

export interface BuildArticle12RecordInput {
  decision: "ALLOW" | "DENY";
  reasonCode: string;
  errorCode?: AegisErrorCode;
  network: ConcordiumNetworkId;
  resourcePath: string;
  chain: ExternalChainKind;
  agentAddress: string;
  intentSummary: string;
  /** Per-request intent signature, only when the client presented a signed intent. */
  intentSignatureHex?: string;
  /** Static CIS-8 registration signature. Logged for traceability, never as intent. */
  cis8BindingSignatureHex?: string;
  requestIntent?: Article12RequestIntentEvidence;
  tokenAddress: string;
  tokenId?: string;
  ownerAccount?: string;
  badgeValid: boolean;
  cis8Namespace?: string;
  cis8PublicKeyHex?: string;
  challengeId: string;
  minAgeRequired: number;
  zkpValid: boolean;
  zkpReasonCode: string;
  zkpProofDigestHex?: string;
  x402Settlement: X402SponsoredPaymentReceipt | null;
  now?: Date;
}

function stableSortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(stableSortValue);
  }
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    const out: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      if (v !== undefined) {
        out[k] = stableSortValue(v);
      }
    }
    return out;
  }
  return value;
}

export function computeRecordDigestHex(
  recordWithoutDigest: Omit<Article12AuditRecord, "recordSha256Hex">,
): string {
  const canonical = JSON.stringify(stableSortValue(recordWithoutDigest));
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function buildArticle12AuditRecord(input: BuildArticle12RecordInput): Article12AuditRecord {
  const now = input.now ?? new Date();
  const base: Omit<Article12AuditRecord, "recordSha256Hex"> = {
    recordId: `aegis12_${crypto.randomUUID()}`,
    schema: "aegis402-eu-ai-act-art12/v1",
    regulatoryBasis: EU_AI_ACT_ARTICLE_REF,
    timestampUtc: now.toISOString(),
    decision: input.decision,
    reasonCode: input.reasonCode,
    ...(input.errorCode ? { errorCode: input.errorCode } : {}),
    network: input.network,
    resourcePath: input.resourcePath,
    actionIntent: {
      chain: input.chain,
      agentAddress: input.agentAddress,
      intentSummary: input.intentSummary,
      intentSummarySha256Hex: crypto
        .createHash("sha256")
        .update(typeof input.intentSummary === "string" ? input.intentSummary : "", "utf8")
        .digest("hex"),
      intentSignatureHex: input.intentSignatureHex,
      cis8BindingSignatureHex: input.cis8BindingSignatureHex,
      requestIntent: input.requestIntent ?? {
        status: "NOT_EVALUATED",
        reasonCode: "SKIPPED",
        intentSummarySigned: false,
      },
    },
    identityAnchor: {
      tokenAddress: input.tokenAddress,
      tokenId: input.tokenId,
      ownerAccount: input.ownerAccount,
      badgeValid: input.badgeValid,
      cis8Namespace: input.cis8Namespace,
      cis8PublicKeyHex: input.cis8PublicKeyHex,
    },
    zkpCompliance: {
      challengeId: input.challengeId,
      minAgeRequired: input.minAgeRequired,
      valid: input.zkpValid,
      reasonCode: input.zkpReasonCode,
      proofDigestHex: input.zkpProofDigestHex,
    },
    x402Settlement: input.x402Settlement,
  };

  return {
    ...base,
    recordSha256Hex: computeRecordDigestHex(base),
  };
}

export function verifyArticle12RecordIntegrity(record: Article12AuditRecord): boolean {
  const { recordSha256Hex, ...rest } = record;
  return computeRecordDigestHex(rest) === recordSha256Hex;
}

export class Article12AuditLedger {
  private readonly records: Article12AuditRecord[] = [];

  append(record: Article12AuditRecord): Article12AuditRecord {
    this.records.unshift(record);
    if (this.records.length > 500) {
      this.records.length = 500;
    }
    return record;
  }

  list(limit = 50): Article12AuditRecord[] {
    return this.records.slice(0, limit);
  }

  exportBundleJson(): {
    exportedAtUtc: string;
    schema: string;
    regulatoryBasis: string;
    totalRecords: number;
    allowCount: number;
    denyCount: number;
    records: Article12AuditRecord[];
  } {
    return {
      exportedAtUtc: new Date().toISOString(),
      schema: "aegis402-eu-ai-act-art12-bundle/v1",
      regulatoryBasis: EU_AI_ACT_ARTICLE_REF,
      totalRecords: this.records.length,
      allowCount: this.records.filter((r) => r.decision === "ALLOW").length,
      denyCount: this.records.filter((r) => r.decision === "DENY").length,
      records: [...this.records],
    };
  }
}
