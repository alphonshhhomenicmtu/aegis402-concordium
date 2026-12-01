import crypto from "node:crypto";
import { EU_AI_ACT_ARTICLE_REF, type ConcordiumNetworkId } from "../constants.js";
import {
  appendJsonLineSync,
  isDiskPersistencePath,
  readJsonLinesIfExistsSync,
} from "../storage/atomicJsonStore.js";
import type {
  AegisErrorCode,
  Article12AuditRecord,
  Article12ChainVerificationResult,
  Article12FieldMappingEntry,
  Article12RequestIntentEvidence,
  ExternalChainKind,
  X402SponsoredPaymentReceipt,
} from "../types.js";

/** Genesis `prevHash` for sequence #1 of a tamper-evident Article 12 audit chain. */
export const ARTICLE12_GENESIS_HASH = "0".repeat(64);

/**
 * Normative field-to-clause mapping from `Article12AuditRecord` to
 * Regulation (EU) 2024/1689 (EU AI Act) Article 12 (Record-keeping).
 */
export const ARTICLE12_FIELD_MAPPING: readonly Article12FieldMappingEntry[] = [
  {
    articleClause: "Art. 12(1) — Automatic Event Logging & Integrity",
    requirement:
      "Automatic recording of events over the AI system's lifetime with tamper-evident ordering and completeness.",
    recordFields: [
      "seq",
      "prevHash",
      "recordSha256Hex",
      "recordId",
      "schema",
      "regulatoryBasis",
      "timestampUtc",
    ],
  },
  {
    articleClause: "Art. 12(2)(a) — Risk & Anomaly Identification",
    requirement:
      "Enable identification of situations that may result in substantial modification or security/compliance risk.",
    recordFields: [
      "decision",
      "reasonCode",
      "errorCode",
      "actionIntent.requestIntent.status",
      "actionIntent.requestIntent.reasonCode",
      "zkpCompliance.reasonCode",
    ],
  },
  {
    articleClause: "Art. 12(2)(b) — Post-Market Monitoring & Transaction Traceability",
    requirement:
      "Facilitate post-market monitoring of inputs, actions, and financial settlement outcomes.",
    recordFields: [
      "network",
      "resourcePath",
      "actionIntent.chain",
      "actionIntent.agentAddress",
      "actionIntent.intentSummary",
      "actionIntent.intentSummarySha256Hex",
      "actionIntent.intentSignatureHex",
      "actionIntent.requestIntent.nonce",
      "actionIntent.requestIntent.payloadSha256Hex",
      "x402Settlement",
    ],
  },
  {
    articleClause: "Art. 12(2)(c) — Monitoring of Operations & Accountable Operator Attribution",
    requirement:
      "Enable deployers to trace autonomous agent activity back to a verifiable accountable identity.",
    recordFields: [
      "identityAnchor.tokenAddress",
      "identityAnchor.tokenId",
      "identityAnchor.ownerAccount",
      "identityAnchor.badgeValid",
      "identityAnchor.cis8Namespace",
      "identityAnchor.cis8PublicKeyHex",
      "actionIntent.cis8BindingSignatureHex",
    ],
  },
  {
    articleClause: "Art. 12(3) — Period of Use, Reference Databases & Zero-PII Verification",
    requirement:
      "Record period of each use and reference verification outcomes without storing raw personal data.",
    recordFields: [
      "timestampUtc",
      "actionIntent.requestIntent.issuedAtUtc",
      "actionIntent.requestIntent.expiresAtUtc",
      "zkpCompliance.challengeId",
      "zkpCompliance.minAgeRequired",
      "zkpCompliance.valid",
      "zkpCompliance.proofDigestHex",
    ],
  },
] as const;

export interface BuildArticle12RecordInput {
  /** Optional chain sequence number (automatically assigned by `Article12AuditLedger.append`). */
  seq?: number;
  /** Optional previous record SHA-256 hex digest (automatically assigned by `Article12AuditLedger.append`). */
  prevHash?: string;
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
    seq: input.seq ?? 0,
    prevHash: input.prevHash ?? ARTICLE12_GENESIS_HASH,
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
  if (
    !record ||
    typeof record !== "object" ||
    typeof record.recordSha256Hex !== "string" ||
    !/^[0-9a-f]{64}$/.test(record.recordSha256Hex) ||
    typeof record.prevHash !== "string" ||
    !/^[0-9a-f]{64}$/.test(record.prevHash) ||
    !Number.isSafeInteger(record.seq) ||
    record.seq < 0
  ) {
    return false;
  }
  const { recordSha256Hex, ...rest } = record;
  return computeRecordDigestHex(rest) === recordSha256Hex;
}

/**
 * Verifies an ordered (chronological) SHA-256 hash chain of Article 12 audit records.
 * Detects field edits, deleted records/gaps, reordered records, duplicate sequence numbers,
 * or broken `prevHash` links.
 */
export function verifyArticle12Chain(
  records: readonly Article12AuditRecord[],
  opts?: {
    expectedStartSeq?: number;
    expectedGenesisPrevHash?: string;
  },
): Article12ChainVerificationResult {
  const expectedStartSeq = opts?.expectedStartSeq ?? 1;
  const expectedGenesisPrevHash = opts?.expectedGenesisPrevHash ?? ARTICLE12_GENESIS_HASH;

  if (records.length === 0) {
    return {
      valid: true,
      checkedCount: 0,
      genesisHash: expectedGenesisPrevHash,
      headHash: expectedGenesisPrevHash,
      firstSeq: null,
      lastSeq: null,
    };
  }

  let expectedSeq = expectedStartSeq;
  let expectedPrevHash = expectedGenesisPrevHash;

  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i]!;
    if (rec.seq !== expectedSeq) {
      return {
        valid: false,
        checkedCount: i,
        genesisHash: expectedGenesisPrevHash,
        headHash: expectedPrevHash,
        firstSeq: records[0]!.seq,
        lastSeq: i > 0 ? records[i - 1]!.seq : null,
        brokenAtIndex: i,
        brokenAtSeq: rec.seq,
        reason: `Sequence discontinuity at index ${i}: expected seq=${expectedSeq}, got seq=${String(rec.seq)} (possible deletion, gap, or reordering).`,
      };
    }

    if (rec.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: i,
        genesisHash: expectedGenesisPrevHash,
        headHash: expectedPrevHash,
        firstSeq: records[0]!.seq,
        lastSeq: i > 0 ? records[i - 1]!.seq : null,
        brokenAtIndex: i,
        brokenAtSeq: rec.seq,
        reason: `Hash-chain link mismatch at seq=${rec.seq}: expected prevHash=${expectedPrevHash}, got ${String(rec.prevHash)}.`,
      };
    }

    if (!verifyArticle12RecordIntegrity(rec)) {
      return {
        valid: false,
        checkedCount: i,
        genesisHash: expectedGenesisPrevHash,
        headHash: expectedPrevHash,
        firstSeq: records[0]!.seq,
        lastSeq: i > 0 ? records[i - 1]!.seq : null,
        brokenAtIndex: i,
        brokenAtSeq: rec.seq,
        reason: `Record digest mismatch at seq=${rec.seq} (${rec.recordId}): payload was modified after sealing.`,
      };
    }

    expectedPrevHash = rec.recordSha256Hex;
    expectedSeq += 1;
  }

  return {
    valid: true,
    checkedCount: records.length,
    genesisHash: expectedGenesisPrevHash,
    headHash: expectedPrevHash,
    firstSeq: records[0]!.seq,
    lastSeq: records[records.length - 1]!.seq,
  };
}

export interface Article12AuditLedgerOptions {
  /** Maximum in-memory records retained (default 10,000). */
  maxRecords?: number;
  /** Optional append-only JSONL path on disk (`:memory:` or omitted = in-memory). */
  persistencePath?: string;
}

export class Article12AuditLedger {
  private readonly records: Article12AuditRecord[] = []; // Stored chronologically (seq 1..N)
  private readonly maxRecords: number;
  private readonly persistencePath?: string;
  private nextSeq = 1;
  private headHash = ARTICLE12_GENESIS_HASH;
  private anchorSeq = 1;
  private anchorPrevHash = ARTICLE12_GENESIS_HASH;

  constructor(opts?: Article12AuditLedgerOptions) {
    this.maxRecords = Math.max(1, opts?.maxRecords ?? 10_000);
    this.persistencePath = isDiskPersistencePath(opts?.persistencePath)
      ? opts.persistencePath.trim()
      : undefined;
    this.loadFromDiskIfConfigured();
  }

  private loadFromDiskIfConfigured(): void {
    if (!this.persistencePath) return;
    const loaded = readJsonLinesIfExistsSync<Article12AuditRecord>(this.persistencePath);
    if (!loaded || loaded.length === 0) return;

    const first = loaded[0]!;
    this.anchorSeq = first.seq;
    this.anchorPrevHash = first.prevHash;

    for (const rec of loaded) {
      this.records.push(rec);
    }
    const last = this.records[this.records.length - 1]!;
    this.nextSeq = last.seq + 1;
    this.headHash = last.recordSha256Hex;
    this.enforceInMemoryCap();
  }

  private enforceInMemoryCap(): void {
    while (this.records.length > this.maxRecords) {
      const removed = this.records.shift();
      if (removed) {
        this.anchorSeq = removed.seq + 1;
        this.anchorPrevHash = removed.recordSha256Hex;
      }
    }
  }

  get size(): number {
    return this.records.length;
  }

  get currentHeadHash(): string {
    return this.headHash;
  }

  /**
   * Appends a record to the tamper-evident SHA-256 hash chain, assigning monotonic `seq`,
   * linking `prevHash` to the prior record's `recordSha256Hex`, and resealing `recordSha256Hex`.
   */
  append(record: Article12AuditRecord): Article12AuditRecord {
    const { recordSha256Hex: _ignored, ...rest } = record;
    const chainedBase: Omit<Article12AuditRecord, "recordSha256Hex"> = {
      ...rest,
      seq: this.nextSeq,
      prevHash: this.headHash,
    };
    const sealed: Article12AuditRecord = {
      ...chainedBase,
      recordSha256Hex: computeRecordDigestHex(chainedBase),
    };
    this.records.push(sealed);
    this.nextSeq += 1;
    this.headHash = sealed.recordSha256Hex;
    if (this.persistencePath) {
      appendJsonLineSync(this.persistencePath, sealed);
    }
    this.enforceInMemoryCap();
    return sealed;
  }

  /** Returns up to `limit` most recent records, newest first (for console/API pagination). */
  list(limit = 50): Article12AuditRecord[] {
    if (limit <= 0) return [];
    return this.records.slice(-limit).reverse();
  }

  /** Returns records in ascending chain order (`seq` 1..N) for hash-chain verification. */
  listChronological(): Article12AuditRecord[] {
    return [...this.records];
  }

  /** Verifies the entire retained hash chain from its anchor (`seq = 1`, genesis by default). */
  verifyChain(): Article12ChainVerificationResult {
    return verifyArticle12Chain(this.records, {
      expectedStartSeq: this.anchorSeq,
      expectedGenesisPrevHash: this.anchorPrevHash,
    });
  }

  exportBundleJson(): {
    exportedAtUtc: string;
    schema: string;
    regulatoryBasis: string;
    genesisHash: string;
    headHash: string;
    chainIntegrity: Article12ChainVerificationResult;
    article12FieldMapping: readonly Article12FieldMappingEntry[];
    totalRecords: number;
    allowCount: number;
    denyCount: number;
    records: Article12AuditRecord[];
  } {
    const chainIntegrity = this.verifyChain();
    return {
      exportedAtUtc: new Date().toISOString(),
      schema: "aegis402-eu-ai-act-art12-bundle/v1",
      regulatoryBasis: EU_AI_ACT_ARTICLE_REF,
      genesisHash: this.anchorPrevHash,
      headHash: this.headHash,
      chainIntegrity,
      article12FieldMapping: ARTICLE12_FIELD_MAPPING,
      totalRecords: this.records.length,
      allowCount: this.records.filter((r) => r.decision === "ALLOW").length,
      denyCount: this.records.filter((r) => r.decision === "DENY").length,
      records: [...this.records],
    };
  }
}
