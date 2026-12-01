import crypto from "node:crypto";
import {
  AccountAddress,
  Cbor,
  CborAccountAddress,
  TokenAmount,
} from "@concordium/web-sdk";
import { MAX_EXPIRY_OFFSET_SECONDS } from "@x402/concordium";
import type { PaymentPayload, PaymentRequirements } from "@x402/core/types";
import { AEGIS_REPLAY_CACHE_TTL_MS } from "../constants.js";
import {
  isDiskPersistencePath,
  readJsonIfExistsSync,
  writeJsonAtomicSync,
} from "../storage/atomicJsonStore.js";
import type { AegisErrorCode } from "../types.js";

const DEFAULT_REPLAY_CACHE_MAX_ENTRIES = 10_000;
export const DEFAULT_REPLAY_CACHE_TTL_MS = AEGIS_REPLAY_CACHE_TTL_MS; // 900 s (> 600 s max Concordium tx expiry)
const MAX_HEADER_BYTES = 65_536;
const DAY_WINDOW_MS = 24 * 60 * 60 * 1_000;

export interface ReplayCacheOptions {
  maxEntries?: number;
  ttlMs?: number;
  nowFn?: () => number;
  /** Optional on-disk JSON file path for durable cross-restart replay protection (`:memory:` or omitted = in-memory). */
  persistencePath?: string;
}

export interface ReplayAcquireResult {
  allowed: boolean;
  errorCode?: AegisErrorCode;
  reasonCode?: string;
  httpStatus?: number;
  detail?: string;
  keys: string[];
}

interface PersistedReplaySnapshot {
  schema: "aegis402-replay-cache/v1";
  entries: Array<[string, number]>;
}

/**
 * Fail-closed TTL replay cache with synchronous in-flight locking and optional atomic disk
 * persistence across process restarts.
 *
 * Security invariant: unexpired replay entries are NEVER evicted before their TTL expires.
 * When the store reaches `maxEntries` active unexpired entries, new acquisitions fail closed
 * (`REPLAY_CACHE_CAPACITY_EXCEEDED`, HTTP 503) rather than allowing a flood to evict an active nonce.
 */
export class BoundedReplayCache {
  private readonly settled = new Map<string, number>(); // key -> expiresAtMs
  private readonly inFlight = new Set<string>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly nowFn: () => number;
  private readonly persistencePath?: string;

  constructor(opts?: ReplayCacheOptions) {
    this.maxEntries = Math.max(1, opts?.maxEntries ?? DEFAULT_REPLAY_CACHE_MAX_ENTRIES);
    this.ttlMs = Math.max(1_000, opts?.ttlMs ?? DEFAULT_REPLAY_CACHE_TTL_MS);
    this.nowFn = opts?.nowFn ?? Date.now;
    this.persistencePath = isDiskPersistencePath(opts?.persistencePath)
      ? opts.persistencePath.trim()
      : undefined;
    this.loadFromDiskIfConfigured();
  }

  private loadFromDiskIfConfigured(): void {
    if (!this.persistencePath) return;
    const snap = readJsonIfExistsSync<PersistedReplaySnapshot>(this.persistencePath);
    if (!snap) return;
    if (snap.schema !== "aegis402-replay-cache/v1" || !Array.isArray(snap.entries)) {
      throw new Error(`Invalid replay cache persistence schema at '${this.persistencePath}'.`);
    }
    const nowMs = this.nowFn();
    for (const pair of snap.entries) {
      if (
        Array.isArray(pair) &&
        pair.length === 2 &&
        typeof pair[0] === "string" &&
        typeof pair[1] === "number" &&
        Number.isFinite(pair[1]) &&
        pair[1] > nowMs
      ) {
        this.settled.set(pair[0], pair[1]);
      }
    }
  }

  private persistSync(nowMs: number): void {
    if (!this.persistencePath) return;
    this.pruneExpired(nowMs);
    const snapshot: PersistedReplaySnapshot = {
      schema: "aegis402-replay-cache/v1",
      entries: Array.from(this.settled.entries()),
    };
    writeJsonAtomicSync(this.persistencePath, snapshot);
  }

  get size(): number {
    return this.settled.size;
  }

  get inFlightCount(): number {
    return this.inFlight.size;
  }

  /**
   * Prunes ONLY entries whose TTL has already elapsed (`exp <= nowMs`).
   * Unexpired entries are never evicted.
   */
  pruneExpired(nowOverrideMs?: number): number {
    const nowMs = nowOverrideMs ?? this.nowFn();
    let pruned = 0;
    for (const [key, exp] of this.settled) {
      if (exp <= nowMs) {
        this.settled.delete(key);
        pruned += 1;
      }
    }
    return pruned;
  }

  /**
   * Atomically checks replay cache + in-flight set and acquires lock synchronously.
   * Fails closed if capacity is saturated with unexpired entries (never evicts unexpired nonces).
   */
  tryAcquire(keys: string[], nowOverrideMs?: number): ReplayAcquireResult {
    const nowMs = nowOverrideMs ?? this.nowFn();
    this.pruneExpired(nowMs);
    const uniqueKeys = Array.from(new Set(keys.filter(Boolean)));

    for (const k of uniqueKeys) {
      if (this.inFlight.has(k)) {
        return {
          allowed: false,
          errorCode: "ERR_REPLAY",
          reasonCode: "ERR_REPLAY",
          httpStatus: 409,
          detail: `Concurrent settlement race blocked: payment nonce/payload '${k}' is already in flight.`,
          keys: uniqueKeys,
        };
      }
      const exp = this.settled.get(k);
      if (exp !== undefined && exp > nowMs) {
        return {
          allowed: false,
          errorCode: "ERR_REPLAY",
          reasonCode: "ERR_REPLAY",
          httpStatus: 409,
          detail: `Replay attack blocked: payment authorization '${k}' was already settled.`,
          keys: uniqueKeys,
        };
      }
    }

    // Fail-closed capacity guard: never evict unexpired replay entries under flood.
    if (this.settled.size + this.inFlight.size + uniqueKeys.length > this.maxEntries) {
      return {
        allowed: false,
        errorCode: "ERR_REPLAY",
        reasonCode: "REPLAY_CACHE_CAPACITY_EXCEEDED",
        httpStatus: 503,
        detail: `Fail-closed replay protection store at capacity (${this.settled.size + this.inFlight.size}/${this.maxEntries} unexpired entries); refusing to evict active nonces before TTL.`,
        keys: uniqueKeys,
      };
    }

    for (const k of uniqueKeys) {
      this.inFlight.add(k);
    }
    return { allowed: true, keys: uniqueKeys };
  }

  commit(keys: string[], nowOverrideMs?: number): void {
    const nowMs = nowOverrideMs ?? this.nowFn();
    const expiresAt = nowMs + this.ttlMs;
    this.pruneExpired(nowMs);
    for (const k of keys) {
      this.inFlight.delete(k);
      this.settled.set(k, expiresAt);
    }
    this.persistSync(nowMs);
  }

  abort(keys: string[]): void {
    for (const k of keys) {
      this.inFlight.delete(k);
    }
  }
}

export interface VelocityCapConfig {
  maxRequestsPerWindow?: number;
  windowMs?: number;
  maxSinglePaymentAtomic?: bigint;
  dailySpendCapAtomic?: bigint;
  nowFn?: () => number;
}

interface SpendLedgerEntry {
  timestampMs: number;
  amountAtomic: bigint;
}

export interface BudgetReservation {
  allowed: boolean;
  errorCode?: AegisErrorCode;
  reasonCode?: string;
  detail?: string;
  release: () => void;
  commit: () => void;
}

/**
 * Per-agent & per-payer velocity limiter + 24-hour rolling spending cap circuit breaker.
 * Uses synchronous pre-settlement reservations so concurrent requests cannot overshoot caps.
 */
export class AgentSpendCircuitBreaker {
  readonly maxRequestsPerWindow: number;
  readonly windowMs: number;
  readonly maxSinglePaymentAtomic: bigint;
  readonly dailySpendCapAtomic: bigint;
  private readonly nowFn: () => number;
  private readonly velocityBuckets = new Map<string, number[]>();
  private readonly spendBuckets = new Map<string, SpendLedgerEntry[]>();
  private readonly maxTrackedSubjects = 5_000;

  constructor(opts?: VelocityCapConfig) {
    this.maxRequestsPerWindow = Math.max(1, opts?.maxRequestsPerWindow ?? 60);
    this.windowMs = Math.max(1_000, opts?.windowMs ?? 60_000);
    this.maxSinglePaymentAtomic = opts?.maxSinglePaymentAtomic ?? 100_000_000n; // 100 CCD / USDR
    this.dailySpendCapAtomic = opts?.dailySpendCapAtomic ?? 500_000_000n; // 500 CCD / USDR
    this.nowFn = opts?.nowFn ?? Date.now;
  }

  private pruneSubjectMaps(): void {
    while (this.velocityBuckets.size > this.maxTrackedSubjects) {
      const oldest = this.velocityBuckets.keys().next().value;
      if (!oldest) break;
      this.velocityBuckets.delete(oldest);
    }
    while (this.spendBuckets.size > this.maxTrackedSubjects) {
      const oldest = this.spendBuckets.keys().next().value;
      if (!oldest) break;
      this.spendBuckets.delete(oldest);
    }
  }

  reserve(params: {
    agentKey: string;
    payerKey: string;
    asset: string;
    amountAtomic: bigint;
    nowOverrideMs?: number;
  }): BudgetReservation {
    const nowMs = params.nowOverrideMs ?? this.nowFn();
    const noop = () => {};

    if (params.amountAtomic <= 0n) {
      return {
        allowed: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "ERR_PAYMENT_INVALID",
        detail: "Payment amount must be strictly positive.",
        release: noop,
        commit: noop,
      };
    }

    if (params.amountAtomic > this.maxSinglePaymentAtomic) {
      return {
        allowed: false,
        errorCode: "ERR_CAP_EXCEEDED",
        reasonCode: "ERR_CAP_EXCEEDED",
        detail: `Single payment ${params.amountAtomic} atomic ${params.asset} exceeds per-tx cap (${this.maxSinglePaymentAtomic}).`,
        release: noop,
        commit: noop,
      };
    }

    const subjects = Array.from(new Set([params.agentKey, params.payerKey].filter(Boolean)));
    const velCutoff = nowMs - this.windowMs;
    const spendCutoff = nowMs - DAY_WINDOW_MS;

    // Step 1: Check velocity and 24h rolling spend across all bound subjects
    for (const sub of subjects) {
      const vList = (this.velocityBuckets.get(sub) ?? []).filter((t) => t > velCutoff);
      this.velocityBuckets.set(sub, vList);
      if (vList.length >= this.maxRequestsPerWindow) {
        return {
          allowed: false,
          errorCode: "ERR_CAP_EXCEEDED",
          reasonCode: "ERR_CAP_EXCEEDED",
          detail: `Velocity circuit breaker tripped for '${sub}': max ${this.maxRequestsPerWindow} requests per ${this.windowMs}ms window.`,
          release: noop,
          commit: noop,
        };
      }

      const assetKey = `${sub}|${params.asset.toUpperCase()}`;
      const sList = (this.spendBuckets.get(assetKey) ?? []).filter((e) => e.timestampMs > spendCutoff);
      this.spendBuckets.set(assetKey, sList);
      const spent24h = sList.reduce((acc, item) => acc + item.amountAtomic, 0n);
      if (spent24h + params.amountAtomic > this.dailySpendCapAtomic) {
        return {
          allowed: false,
          errorCode: "ERR_CAP_EXCEEDED",
          reasonCode: "ERR_CAP_EXCEEDED",
          detail: `Daily 24h spending cap exceeded for '${sub}' (${params.asset}): spent=${spent24h}, requested=${params.amountAtomic}, cap=${this.dailySpendCapAtomic}.`,
          release: noop,
          commit: noop,
        };
      }
    }

    // Step 2: Synchronously reserve slots so concurrent bursts cannot bypass limits
    const reservedEntries: Array<{ sub: string; assetKey: string; entry: SpendLedgerEntry }> = [];
    for (const sub of subjects) {
      const vList = this.velocityBuckets.get(sub) ?? [];
      vList.push(nowMs);
      this.velocityBuckets.set(sub, vList);

      const assetKey = `${sub}|${params.asset.toUpperCase()}`;
      const sList = this.spendBuckets.get(assetKey) ?? [];
      const entry: SpendLedgerEntry = { timestampMs: nowMs, amountAtomic: params.amountAtomic };
      sList.push(entry);
      this.spendBuckets.set(assetKey, sList);
      reservedEntries.push({ sub, assetKey, entry });
    }
    this.pruneSubjectMaps();

    let settledState: "pending" | "committed" | "released" = "pending";
    return {
      allowed: true,
      commit: () => {
        if (settledState === "pending") {
          settledState = "committed";
        }
      },
      release: () => {
        if (settledState !== "pending") return;
        settledState = "released";
        for (const item of reservedEntries) {
          const vList = this.velocityBuckets.get(item.sub);
          if (vList) {
            const idx = vList.indexOf(nowMs);
            if (idx >= 0) vList.splice(idx, 1);
          }
          const sList = this.spendBuckets.get(item.assetKey);
          if (sList) {
            const idx = sList.indexOf(item.entry);
            if (idx >= 0) sList.splice(idx, 1);
          }
        }
      },
    };
  }
}

export interface ParsedPaymentHeaderResult {
  ok: boolean;
  payload?: PaymentPayload;
  errorCode?: AegisErrorCode;
  reasonCode?: string;
  httpStatus?: number;
  detail?: string;
}

function hasForbiddenPrototypeKeys(rawJson: string): boolean {
  return /"(?:__proto__|constructor|prototype)"\s*:/.test(rawJson);
}

/**
 * Encodes a `PaymentPayload` as a canonical Base64 `PAYMENT-SIGNATURE` HTTP header value.
 */
export function encodePaymentSignatureHeader(payload: PaymentPayload): string {
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

/**
 * Strictly validates and decodes an x402 v2 `PAYMENT-SIGNATURE` HTTP header.
 */
export function parsePaymentSignatureHeader(rawHeader: unknown): ParsedPaymentHeaderResult {
  if (typeof rawHeader !== "string" || rawHeader.trim().length === 0) {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "PAYMENT-SIGNATURE header must be a non-empty Base64-encoded string.",
    };
  }
  const trimmed = rawHeader.trim();
  if (trimmed.length > MAX_HEADER_BYTES) {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: `PAYMENT-SIGNATURE header exceeds maximum allowed size (${MAX_HEADER_BYTES} bytes).`,
    };
  }

  // Normalize Base64URL to standard Base64 and enforce strict alphabet + padding check
  const normalizedB64 = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  const paddedB64 =
    normalizedB64.length % 4 === 0
      ? normalizedB64
      : normalizedB64 + "=".repeat(4 - (normalizedB64.length % 4));
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(paddedB64)) {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "PAYMENT-SIGNATURE header contains invalid Base64 characters.",
    };
  }

  let decodedText: string;
  try {
    const buf = Buffer.from(paddedB64, "base64");
    decodedText = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "PAYMENT-SIGNATURE header is not valid UTF-8 Base64.",
    };
  }

  if (hasForbiddenPrototypeKeys(decodedText)) {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "PAYMENT-SIGNATURE header rejected due to forbidden prototype-pollution keys.",
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decodedText);
  } catch {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "PAYMENT-SIGNATURE header decoded to invalid JSON.",
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "PAYMENT-SIGNATURE JSON root must be an object.",
    };
  }

  const candidate = parsed as Partial<PaymentPayload>;
  if (candidate.x402Version !== 2) {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: `Unsupported x402Version '${String(candidate.x402Version)}' (expected 2).`,
    };
  }
  if (
    !candidate.accepted ||
    typeof candidate.accepted !== "object" ||
    !candidate.payload ||
    typeof candidate.payload !== "object"
  ) {
    return {
      ok: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "PAYMENT-SIGNATURE JSON must include 'accepted' and 'payload' objects.",
    };
  }

  return {
    ok: true,
    payload: candidate as PaymentPayload,
  };
}

export interface DecodedPltTransferDetails {
  tokenId: string;
  recipient: string;
  amountAtomic: bigint;
  decimals: number;
}

/**
 * Decodes a Concordium V1 `tokenUpdate` CBOR transfer operation deterministically.
 */
export function decodePltTransferFromPayload(txPayload: {
  type?: string;
  tokenId?: string;
  operations?: unknown;
}): DecodedPltTransferDetails | { error: string } {
  if (!txPayload.tokenId || typeof txPayload.tokenId !== "string") {
    return { error: "missing_token_id" };
  }
  if (!txPayload.operations) {
    return { error: "missing_token_operations" };
  }
  let ops: unknown;
  try {
    ops = Cbor.decode(Cbor.fromJSON(txPayload.operations as never), "TokenOperation[]" as never);
  } catch {
    return { error: "invalid_token_operations" };
  }
  if (!Array.isArray(ops) || ops.length !== 1) {
    return { error: "unexpected_token_operations_count" };
  }
  const op = ops[0] as Record<string, unknown> | undefined;
  if (!op || typeof op !== "object" || !("transfer" in op)) {
    return { error: "unexpected_token_operation" };
  }
  const transfer = op.transfer as { recipient?: unknown; amount?: unknown } | undefined;
  if (!transfer || typeof transfer !== "object") {
    return { error: "invalid_token_transfer" };
  }
  if (!CborAccountAddress.instanceOf(transfer.recipient)) {
    return { error: "invalid_token_recipient" };
  }
  if (!TokenAmount.instanceOf(transfer.amount)) {
    return { error: "invalid_token_amount" };
  }
  return {
    tokenId: txPayload.tokenId,
    recipient: transfer.recipient.address.toString(),
    amountAtomic: transfer.amount.value,
    decimals: transfer.amount.decimals,
  };
}

/**
 * Returns the canonical (alias counter 0) Base58 form of a Concordium account address.
 * Concordium accounts have up to 2^24 aliases that share the first 29 bytes and the
 * same nonce space, so identity comparisons and replay keys must use this form.
 */
export function canonicalConcordiumAccount(address: unknown): string | null {
  if (typeof address !== "string" || address.length === 0) return null;
  try {
    return AccountAddress.getAlias(AccountAddress.fromBase58(address), 0).address;
  } catch {
    return null;
  }
}

export interface PaymentBindingValidationResult {
  valid: boolean;
  errorCode?: AegisErrorCode;
  reasonCode?: string;
  httpStatus?: number;
  detail?: string;
  sender?: string;
  nonce?: bigint;
  amountAtomic?: bigint;
  replayKeys?: string[];
}

/**
 * Validates that an untrusted client `PaymentPayload` matches the server's authoritative
 * `PaymentRequirements` (closing client-supplied `accepted` tampering), checks strict
 * expiry bounds, sender/sponsor/payTo separation, and computes deterministic replay keys.
 */
export function validatePaymentAuthorizationBindings(
  paymentPayload: PaymentPayload,
  serverRequirements: PaymentRequirements,
  opts?: {
    nowEpochSeconds?: number;
    maxExpiryOffsetSeconds?: number;
  },
): PaymentBindingValidationResult {
  if (!paymentPayload || typeof paymentPayload !== "object") {
    return {
      valid: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "Missing or non-object x402 paymentPayload.",
    };
  }
  if (paymentPayload.x402Version !== 2) {
    return {
      valid: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: `Unsupported x402Version '${String(paymentPayload.x402Version)}'.`,
    };
  }

  const accepted = paymentPayload.accepted;
  if (!accepted || typeof accepted !== "object") {
    return {
      valid: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "Missing paymentPayload.accepted descriptor.",
    };
  }

  // Exact binding of client-accepted terms against server-authoritative requirements
  if (accepted.scheme !== serverRequirements.scheme) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "unsupported_scheme",
      httpStatus: 402,
      detail: `Scheme mismatch: expected '${serverRequirements.scheme}', got '${String(accepted.scheme)}'.`,
    };
  }
  if (accepted.network !== serverRequirements.network) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "network_mismatch",
      httpStatus: 402,
      detail: `Network mismatch: expected '${serverRequirements.network}', got '${String(accepted.network)}'.`,
    };
  }
  if ((accepted.asset ?? "").toUpperCase() !== serverRequirements.asset.toUpperCase()) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "asset_type_mismatch",
      httpStatus: 402,
      detail: `Asset mismatch: server requires '${serverRequirements.asset}', client offered '${String(accepted.asset)}'.`,
    };
  }
  if (accepted.payTo !== serverRequirements.payTo) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "recipient_mismatch",
      httpStatus: 402,
      detail: `Recipient mismatch: server requires payTo '${serverRequirements.payTo}', client offered '${String(accepted.payTo)}'.`,
    };
  }
  if (
    typeof accepted.amount !== "string" ||
    !/^[1-9]\d*$/.test(accepted.amount) ||
    accepted.amount !== serverRequirements.amount
  ) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "amount_mismatch",
      httpStatus: 402,
      detail: `Amount mismatch: server requires exact atomic amount '${serverRequirements.amount}', client offered '${String(accepted.amount)}'.`,
    };
  }

  const expectedSponsor = serverRequirements.extra?.feePayer;
  if (
    typeof expectedSponsor === "string" &&
    expectedSponsor.length > 0 &&
    accepted.extra?.feePayer !== undefined &&
    accepted.extra.feePayer !== expectedSponsor
  ) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "sponsor_mismatch",
      httpStatus: 402,
      detail: `Fee sponsor mismatch: expected '${expectedSponsor}', got '${String(accepted.extra?.feePayer)}'.`,
    };
  }

  const inner = paymentPayload.payload as
    | {
        sender?: unknown;
        signedTransaction?: {
          version?: unknown;
          header?: {
            sender?: unknown;
            nonce?: unknown;
            expiry?: unknown;
            sponsor?: { account?: string; address?: string };
          };
          payload?: {
            type?: string;
            toAddress?: string;
            amount?: string | number;
            tokenId?: string;
            operations?: unknown;
          };
          signatures?: Record<string, unknown>;
        };
      }
    | undefined;

  if (!inner || typeof inner !== "object" || !inner.signedTransaction || typeof inner.signedTransaction !== "object") {
    return {
      valid: false,
      errorCode: "ERR_MALFORMED_HEADER",
      reasonCode: "ERR_MALFORMED_HEADER",
      httpStatus: 400,
      detail: "Missing payload.signedTransaction object.",
    };
  }

  const tx = inner.signedTransaction;
  if (tx.version !== 1 || !tx.header || typeof tx.header !== "object" || !tx.payload || typeof tx.payload !== "object") {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "invalid_transaction_format",
      httpStatus: 402,
      detail: "Concordium x402 payload must be a V1 sponsored transaction.",
    };
  }

  const headerSender = typeof tx.header.sender === "string" ? tx.header.sender : "";
  try {
    AccountAddress.fromBase58(headerSender);
  } catch {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "invalid_sender_address",
      httpStatus: 402,
      detail: `Invalid Base58 sender address '${headerSender}'.`,
    };
  }

  if (inner.sender !== undefined && inner.sender !== headerSender) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "sender_header_mismatch",
      httpStatus: 402,
      detail: "payload.sender does not match signedTransaction.header.sender.",
    };
  }

  // Nonce validation
  let nonceBig: bigint;
  try {
    if (typeof tx.header.nonce !== "number" && typeof tx.header.nonce !== "string" && typeof tx.header.nonce !== "bigint") {
      throw new Error("invalid nonce");
    }
    nonceBig = BigInt(tx.header.nonce);
    if (nonceBig < 1n) throw new Error("nonce < 1");
  } catch {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "preflight_invalid_account_nonce",
      httpStatus: 402,
      detail: "Transaction header.nonce must be an integer >= 1.",
    };
  }

  // Strict expiry timestamp bounds
  const nowSec = opts?.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  const maxOffset = Math.min(
    opts?.maxExpiryOffsetSeconds ?? MAX_EXPIRY_OFFSET_SECONDS,
    Math.max(1, serverRequirements.maxTimeoutSeconds ?? MAX_EXPIRY_OFFSET_SECONDS),
  );
  const expiry = tx.header.expiry;
  if (typeof expiry !== "number" || !Number.isSafeInteger(expiry) || expiry <= 0) {
    return {
      valid: false,
      errorCode: "ERR_EXPIRED",
      reasonCode: "invalid_expiry_field",
      httpStatus: 402,
      detail: "Transaction header.expiry must be a positive safe integer epoch timestamp.",
    };
  }
  if (expiry <= nowSec) {
    return {
      valid: false,
      errorCode: "ERR_EXPIRED",
      reasonCode: "transaction_expired",
      httpStatus: 402,
      detail: `Payment authorization expired at ${expiry} (now=${nowSec}).`,
    };
  }
  if (expiry > nowSec + maxOffset) {
    return {
      valid: false,
      errorCode: "ERR_EXPIRED",
      reasonCode: "expiry_too_far_in_future",
      httpStatus: 402,
      detail: `Payment authorization expiry (${expiry}) exceeds max window (${nowSec + maxOffset}).`,
    };
  }

  // Sponsor & Sender / PayTo separation (x402 Rules 3, 4, 9)
  const txSponsor = tx.header.sponsor?.account ?? tx.header.sponsor?.address ?? "";
  if (!txSponsor || (typeof expectedSponsor === "string" && expectedSponsor && txSponsor !== expectedSponsor)) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "sponsor_mismatch",
      httpStatus: 402,
      detail: `Signed transaction sponsor '${txSponsor || "missing"}' does not match gateway facilitator '${String(expectedSponsor)}'.`,
    };
  }
  // Alias-aware comparisons: an alias of the same account must not slip past Rules 4 and 9.
  const canonSender = canonicalConcordiumAccount(headerSender) ?? headerSender;
  const canonSponsor = canonicalConcordiumAccount(txSponsor);
  const canonPayTo = canonicalConcordiumAccount(serverRequirements.payTo);
  if (!canonSponsor || !canonPayTo) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "invalid_sponsor_or_recipient_address",
      httpStatus: 402,
      detail: "Sponsor or payTo is not a valid Base58 Concordium account address.",
    };
  }
  if (canonSender === canonSponsor) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "sponsor_as_sender",
      httpStatus: 402,
      detail: "Sponsor account must not equal sender account (Rule 9).",
    };
  }
  if (canonSponsor === canonPayTo) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "sponsor_as_recipient",
      httpStatus: 402,
      detail: "Sponsor account must not equal recipient payTo account (Rule 9).",
    };
  }
  if (canonSender === canonPayTo) {
    return {
      valid: false,
      errorCode: "ERR_PAYMENT_INVALID",
      reasonCode: "sender_as_recipient",
      httpStatus: 402,
      detail: "Sender account must differ from payTo recipient account (Rule 4).",
    };
  }

  // Inspect inner transfer operation (native CCD vs Concordium PLT TokenUpdate)
  const requiredAmount = BigInt(serverRequirements.amount);
  const isNativeCcd = serverRequirements.asset.toUpperCase() === "CCD";

  if (isNativeCcd) {
    if (tx.payload.type !== "transfer" && tx.payload.type !== "transferWithMemo") {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "asset_type_mismatch",
        httpStatus: 402,
        detail: `Expected native CCD transfer payload, got '${String(tx.payload.type)}'.`,
      };
    }
    if (tx.payload.toAddress !== serverRequirements.payTo) {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "recipient_mismatch",
        httpStatus: 402,
        detail: `Signed tx recipient '${String(tx.payload.toAddress)}' does not match payTo '${serverRequirements.payTo}'.`,
      };
    }
    let txAmt: bigint;
    try {
      txAmt = BigInt(tx.payload.amount ?? "0");
    } catch {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "invalid_amount_format",
        httpStatus: 402,
        detail: "Invalid microCCD amount in signed transaction.",
      };
    }
    if (txAmt !== requiredAmount) {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "amount_mismatch",
        httpStatus: 402,
        detail: `Signed tx microCCD amount (${txAmt}) does not match required amount (${requiredAmount}).`,
      };
    }
  } else {
    if (tx.payload.type !== "tokenUpdate") {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "asset_type_mismatch",
        httpStatus: 402,
        detail: `Expected PLT tokenUpdate payload for '${serverRequirements.asset}', got '${String(tx.payload.type)}'.`,
      };
    }
    const decodedPlt = decodePltTransferFromPayload(tx.payload);
    if ("error" in decodedPlt) {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: decodedPlt.error,
        httpStatus: 402,
        detail: `Invalid PLT tokenUpdate payload: ${decodedPlt.error}.`,
      };
    }
    if (decodedPlt.tokenId.toUpperCase() !== serverRequirements.asset.toUpperCase()) {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "token_id_mismatch",
        httpStatus: 402,
        detail: `PLT tokenId '${decodedPlt.tokenId}' does not match required '${serverRequirements.asset}'.`,
      };
    }
    if (decodedPlt.recipient !== serverRequirements.payTo) {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "recipient_mismatch",
        httpStatus: 402,
        detail: `PLT recipient '${decodedPlt.recipient}' does not match payTo '${serverRequirements.payTo}'.`,
      };
    }
    if (decodedPlt.amountAtomic !== requiredAmount) {
      return {
        valid: false,
        errorCode: "ERR_PAYMENT_INVALID",
        reasonCode: "amount_mismatch",
        httpStatus: 402,
        detail: `PLT transfer amount (${decodedPlt.amountAtomic}) does not match required (${requiredAmount}).`,
      };
    }
  }

  const canonicalTxDigest = crypto
    .createHash("sha256")
    .update(JSON.stringify(tx))
    .digest("hex");

  return {
    valid: true,
    sender: headerSender,
    nonce: nonceBig,
    amountAtomic: requiredAmount,
    replayKeys: [
      `${serverRequirements.network}:nonce:${canonSender}:${nonceBig.toString()}`,
      `${serverRequirements.network}:tx:${canonicalTxDigest}`,
    ],
  };
}
