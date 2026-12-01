import crypto from "node:crypto";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  AEGIS_INTENT_CLOCK_SKEW_SECONDS,
  AEGIS_INTENT_MAX_LIFETIME_SECONDS,
} from "../constants.js";
import {
  strip0x,
  verifyCis8ProofLocally,
  type EphemeralSolanaIdentity,
} from "../crypto/crossChainKeys.js";
import {
  isDiskPersistencePath,
  readJsonIfExistsSync,
  writeJsonAtomicSync,
} from "../storage/atomicJsonStore.js";
import type { Cis8KeyBindingProof, Cis8ProofScheme } from "../types.js";
import { canonicalConcordiumAccount } from "./securityGuard.js";

/**
 * Per-request intent protocol (AEGIS402_INTENT v1).
 *
 * The CIS-8 registration proof only shows that an external key belongs to a Concordium
 * account. That message is public once it is registered, so it cannot authorize a single
 * request. For every paid call the agent signs a fresh intent with the same CIS-8 key. The
 * intent binds the request context, the exact payment, a hash of the human-readable summary,
 * a single-use nonce and a short validity window. The gateway verifies it before it takes a
 * replay lock or reserves any agent budget.
 */
export const REQUEST_INTENT_DOMAIN = "AEGIS402_INTENT";
export const REQUEST_INTENT_VERSION = "v1";
/** Longest validity window the gateway accepts between issuedAt and expiresAt (reconciled to 120 s). */
export const REQUEST_INTENT_MAX_LIFETIME_SECONDS = AEGIS_INTENT_MAX_LIFETIME_SECONDS;
/** Tolerated clock skew for an intent that claims to be issued slightly in the future. */
export const REQUEST_INTENT_CLOCK_SKEW_SECONDS = AEGIS_INTENT_CLOCK_SKEW_SECONDS;

export interface RequestIntentFields {
  version: typeof REQUEST_INTENT_VERSION;
  /** CAIP-2 Concordium network, e.g. `ccd:4221332d34e1694168c2a0c0b3fd0f27`. */
  network: string;
  resourcePath: string;
  tokenAddress: string;
  /** ZKP challenge id issued by the gateway for this request. */
  challengeId: string;
  /** 16 to 64 bytes of client randomness, lowercase hex. Single use. */
  nonce: string;
  issuedAt: number;
  expiresAt: number;
  /** Canonical (alias 0) Base58 badge owner account. */
  ownerAccount: string;
  /** Canonical (alias 0) Base58 account that signs the x402 transfer. */
  payerAccount: string;
  /** Canonical (alias 0) Base58 recipient account. */
  payToAccount: string;
  asset: string;
  amountAtomic: string;
  /** SHA-256 of the UTF-8 intentSummary, lowercase hex. */
  intentSummarySha256Hex: string;
}

export interface SignedRequestIntent {
  fields: RequestIntentFields;
  scheme: Cis8ProofScheme;
  signature_hex: string;
}

export type RequestIntentReasonCode =
  | "INTENT_VERIFIED"
  | "INTENT_SIGNATURE_REQUIRED"
  | "INTENT_MALFORMED"
  | "INTENT_SIGNATURE_INVALID"
  | "INTENT_CONTEXT_MISMATCH"
  | "INTENT_SUMMARY_MISMATCH"
  | "INTENT_NOT_YET_VALID"
  | "INTENT_EXPIRED"
  | "INTENT_WINDOW_TOO_LONG"
  | "INTENT_PAYMENT_MISMATCH"
  | "INTENT_REPLAY"
  | "INTENT_CACHE_CAPACITY_EXCEEDED";

export interface RequestIntentVerification {
  valid: boolean;
  reasonCode: RequestIntentReasonCode;
  httpStatus: number;
  detail: string;
  payloadSha256Hex?: string;
}

export interface RequestIntentExpectation {
  network: string;
  resourcePath: string;
  tokenAddress: string;
  challengeId: string;
  ownerAccount: string;
  payerAccount: string;
  payToAccount: string;
  asset: string;
  amountAtomic: string;
  intentSummary: string;
  nowEpochSeconds: number;
}

const FIELD_ORDER: readonly (keyof RequestIntentFields)[] = [
  "version",
  "network",
  "resourcePath",
  "tokenAddress",
  "challengeId",
  "nonce",
  "issuedAt",
  "expiresAt",
  "ownerAccount",
  "payerAccount",
  "payToAccount",
  "asset",
  "amountAtomic",
  "intentSummarySha256Hex",
];

export function sha256Utf8Hex(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function isSafeField(value: unknown): value is string {
  return (
    typeof value === "string" && value.length > 0 && value.length <= 256 && !/[|\r\n\0]/.test(value)
  );
}

/**
 * Returns a reason string if the fields are structurally invalid, or null if they can be
 * serialized unambiguously. Rejects separators inside fields so two different field sets
 * can never produce the same message.
 */
export function describeMalformedIntentFields(fields: unknown): string | null {
  if (!fields || typeof fields !== "object") return "intent fields are missing";
  const f = fields as Record<string, unknown>;
  if (f.version !== REQUEST_INTENT_VERSION)
    return `unsupported intent version '${String(f.version)}'`;
  for (const key of FIELD_ORDER) {
    if (key === "issuedAt" || key === "expiresAt") {
      if (!Number.isSafeInteger(f[key]) || (f[key] as number) < 0)
        return `${key} must be a non-negative integer`;
      continue;
    }
    if (!isSafeField(f[key])) return `${key} must be a non-empty string without separators`;
  }
  if (!/^[0-9a-f]{32,128}$/.test(f.nonce as string) || (f.nonce as string).length % 2 !== 0) {
    return "nonce must be 16 to 64 bytes of lowercase hex";
  }
  if (!/^[0-9a-f]{64}$/.test(f.intentSummarySha256Hex as string)) {
    return "intentSummarySha256Hex must be 32 bytes of lowercase hex";
  }
  if (!/^[0-9]+$/.test(f.amountAtomic as string))
    return "amountAtomic must be a base-10 integer string";
  for (const key of ["ownerAccount", "payerAccount", "payToAccount"] as const) {
    const canon = canonicalConcordiumAccount(f[key]);
    if (!canon) return `${key} is not a valid Concordium account`;
    if (canon !== f[key]) return `${key} must use the canonical alias-0 form '${canon}'`;
  }
  return null;
}

/** Deterministic UTF-8 message the agent signs: `AEGIS402_INTENT|v1|network|...|summaryHash`. */
export function buildRequestIntentMessage(fields: RequestIntentFields): string {
  const malformed = describeMalformedIntentFields(fields);
  if (malformed) throw new Error(`Cannot serialize request intent: ${malformed}`);
  return [REQUEST_INTENT_DOMAIN, ...FIELD_ORDER.map((key) => String(fields[key]))].join("|");
}

export function buildRequestIntentMessageHex(fields: RequestIntentFields): string {
  return Buffer.from(buildRequestIntentMessage(fields), "utf8").toString("hex");
}

/**
 * Builds intent fields for a request. Account fields are canonicalized here so callers can
 * pass any alias. Throws if an account cannot be parsed.
 */
export function buildRequestIntentFields(params: {
  network: string;
  resourcePath: string;
  tokenAddress: string;
  challengeId: string;
  ownerAccount: string;
  payerAccount: string;
  payToAccount: string;
  asset: string;
  amountAtomic: string | bigint;
  intentSummary: string;
  nowEpochSeconds?: number;
  lifetimeSeconds?: number;
  nonceHex?: string;
}): RequestIntentFields {
  const canon = (label: string, value: string) => {
    const c = canonicalConcordiumAccount(value);
    if (!c) throw new Error(`${label} '${value}' is not a valid Concordium account`);
    return c;
  };
  const issuedAt = params.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  return {
    version: REQUEST_INTENT_VERSION,
    network: params.network,
    resourcePath: params.resourcePath,
    tokenAddress: params.tokenAddress,
    challengeId: params.challengeId,
    nonce: (params.nonceHex ?? crypto.randomBytes(16).toString("hex")).toLowerCase(),
    issuedAt,
    expiresAt: issuedAt + (params.lifetimeSeconds ?? REQUEST_INTENT_MAX_LIFETIME_SECONDS),
    ownerAccount: canon("ownerAccount", params.ownerAccount),
    payerAccount: canon("payerAccount", params.payerAccount),
    payToAccount: canon("payToAccount", params.payToAccount),
    asset: params.asset,
    amountAtomic: params.amountAtomic.toString(),
    intentSummarySha256Hex: sha256Utf8Hex(params.intentSummary),
  };
}

/** Signs a request intent with an EVM key (`ethereum-personal-sign` over the raw message bytes). */
export async function signRequestIntentWithEvmKey(params: {
  privateKeyHex: Hex;
  fields: RequestIntentFields;
}): Promise<SignedRequestIntent> {
  const account = privateKeyToAccount(params.privateKeyHex);
  const sig = await account.signMessage({
    message: { raw: `0x${buildRequestIntentMessageHex(params.fields)}` as Hex },
  });
  return {
    fields: { ...params.fields },
    scheme: "ethereum-personal-sign",
    signature_hex: strip0x(sig).toLowerCase(),
  };
}

/** Signs a request intent with a Solana Ed25519 key (`solana-ed25519` over the raw message bytes). */
export function signRequestIntentWithSolanaKey(params: {
  identity: EphemeralSolanaIdentity;
  fields: RequestIntentFields;
}): SignedRequestIntent {
  const privKey = crypto.createPrivateKey(params.identity.privateKeyPem);
  const signature = crypto.sign(
    null,
    Buffer.from(buildRequestIntentMessageHex(params.fields), "hex"),
    privKey,
  );
  return {
    fields: { ...params.fields },
    scheme: "solana-ed25519",
    signature_hex: signature.toString("hex"),
  };
}

/**
 * Checks structure and signature only, without any request context. Useful for clients and
 * tools that want to confirm a signature before sending it. The gateway uses verifyRequestIntent.
 */
export async function verifyRequestIntentSignature(
  intent: SignedRequestIntent,
  boundKey: Pick<Cis8KeyBindingProof, "chain" | "address" | "externalKey" | "concordiumAccount">,
): Promise<{ valid: boolean; detail: string; payloadSha256Hex?: string }> {
  const malformed = describeMalformedIntentFields(intent?.fields);
  if (malformed) return { valid: false, detail: malformed };
  const messageHex = buildRequestIntentMessageHex(intent.fields);
  const payloadSha256Hex = crypto
    .createHash("sha256")
    .update(Buffer.from(messageHex, "hex"))
    .digest("hex");
  const ok = await verifyCis8ProofLocally({
    chain: boundKey.chain,
    address: boundKey.address,
    concordiumAccount: boundKey.concordiumAccount,
    externalKey: boundKey.externalKey,
    proof: { scheme: intent.scheme, signature_hex: String(intent.signature_hex ?? "") },
    canonicalBytesHex: messageHex,
  });
  return {
    valid: ok,
    detail: ok ? "Signature verifies against the bound CIS-8 key." : "Signature does not verify.",
    payloadSha256Hex,
  };
}

function deny(
  reasonCode: RequestIntentReasonCode,
  detail: string,
  httpStatus = 403,
  payloadSha256Hex?: string,
): RequestIntentVerification {
  return { valid: false, reasonCode, httpStatus, detail, payloadSha256Hex };
}

/**
 * Verifies a signed request intent against the CIS-8 key that already passed the badge check
 * and against the server's own view of the request. Pure: it does not consume the nonce.
 * Checks run in this order: structure, signature, context, summary hash, time, payment.
 * The signature is checked before anything else so unsigned input never reaches state.
 */
export async function verifyRequestIntent(
  intent: SignedRequestIntent | undefined | null,
  boundKey: Pick<Cis8KeyBindingProof, "chain" | "address" | "externalKey" | "concordiumAccount">,
  expected: RequestIntentExpectation,
): Promise<RequestIntentVerification> {
  if (!intent) {
    return deny(
      "INTENT_SIGNATURE_REQUIRED",
      "A per-request intent signed with the agent's CIS-8 key is required before settlement.",
    );
  }
  const malformed = describeMalformedIntentFields(intent.fields);
  if (malformed) return deny("INTENT_MALFORMED", `Request intent is malformed: ${malformed}.`, 400);
  if (
    typeof intent.signature_hex !== "string" ||
    !/^(0x)?[0-9a-fA-F]{2,}$/.test(intent.signature_hex)
  ) {
    return deny("INTENT_MALFORMED", "Request intent signature_hex must be hex.", 400);
  }

  const messageHex = buildRequestIntentMessageHex(intent.fields);
  const payloadSha256Hex = crypto
    .createHash("sha256")
    .update(Buffer.from(messageHex, "hex"))
    .digest("hex");

  const expectedScheme: Cis8ProofScheme =
    boundKey.externalKey.key_type === "ed25519" ? "solana-ed25519" : "ethereum-personal-sign";
  if (intent.scheme !== expectedScheme) {
    return deny(
      "INTENT_SIGNATURE_INVALID",
      `Intent scheme '${String(intent.scheme)}' does not match the bound ${boundKey.externalKey.key_type} key.`,
      403,
      payloadSha256Hex,
    );
  }
  const sigOk = await verifyCis8ProofLocally({
    chain: boundKey.chain,
    address: boundKey.address,
    concordiumAccount: boundKey.concordiumAccount,
    externalKey: boundKey.externalKey,
    proof: { scheme: intent.scheme, signature_hex: intent.signature_hex },
    canonicalBytesHex: messageHex,
  });
  if (!sigOk) {
    return deny(
      "INTENT_SIGNATURE_INVALID",
      "Request intent signature does not verify against the CIS-8 key bound to this badge.",
      403,
      payloadSha256Hex,
    );
  }

  const f = intent.fields;
  const canonOwner = canonicalConcordiumAccount(expected.ownerAccount);
  const contextChecks: [string, string, string | null][] = [
    ["network", f.network, expected.network],
    ["resourcePath", f.resourcePath, expected.resourcePath],
    ["tokenAddress", f.tokenAddress, expected.tokenAddress],
    ["challengeId", f.challengeId, expected.challengeId],
    ["ownerAccount", f.ownerAccount, canonOwner],
  ];
  for (const [name, got, want] of contextChecks) {
    if (want === null || got !== want) {
      return deny(
        "INTENT_CONTEXT_MISMATCH",
        `Signed intent ${name} '${got}' does not match the request (${String(want)}).`,
        403,
        payloadSha256Hex,
      );
    }
  }

  if (
    typeof expected.intentSummary !== "string" ||
    f.intentSummarySha256Hex !== sha256Utf8Hex(expected.intentSummary)
  ) {
    return deny(
      "INTENT_SUMMARY_MISMATCH",
      "intentSummary does not match the SHA-256 the agent signed.",
      403,
      payloadSha256Hex,
    );
  }

  if (f.expiresAt <= f.issuedAt || f.expiresAt - f.issuedAt > REQUEST_INTENT_MAX_LIFETIME_SECONDS) {
    return deny(
      "INTENT_WINDOW_TOO_LONG",
      `Intent validity window must be 1..${REQUEST_INTENT_MAX_LIFETIME_SECONDS}s.`,
      403,
      payloadSha256Hex,
    );
  }
  if (f.issuedAt > expected.nowEpochSeconds + REQUEST_INTENT_CLOCK_SKEW_SECONDS) {
    return deny("INTENT_NOT_YET_VALID", "Intent issuedAt is in the future.", 403, payloadSha256Hex);
  }
  if (f.expiresAt <= expected.nowEpochSeconds) {
    return deny(
      "INTENT_EXPIRED",
      `Intent expired at ${new Date(f.expiresAt * 1000).toISOString()}.`,
      403,
      payloadSha256Hex,
    );
  }

  const paymentChecks: [string, string, string | null][] = [
    ["payerAccount", f.payerAccount, canonicalConcordiumAccount(expected.payerAccount)],
    ["payToAccount", f.payToAccount, canonicalConcordiumAccount(expected.payToAccount)],
    ["asset", f.asset, expected.asset],
    ["amountAtomic", f.amountAtomic, expected.amountAtomic],
  ];
  for (const [name, got, want] of paymentChecks) {
    if (want === null || got !== want) {
      return deny(
        "INTENT_PAYMENT_MISMATCH",
        `Signed intent ${name} '${got}' does not match the x402 payment (${String(want)}).`,
        403,
        payloadSha256Hex,
      );
    }
  }

  return {
    valid: true,
    reasonCode: "INTENT_VERIFIED",
    httpStatus: 200,
    detail: "Per-request intent verified.",
    payloadSha256Hex,
  };
}

export interface RequestIntentNonceCacheOptions {
  maxEntries?: number;
  /** Optional on-disk JSON file path for durable cross-restart intent-nonce replay protection. */
  persistencePath?: string;
  nowEpochSecondsFn?: () => number;
}

export interface RequestIntentConsumeResult {
  allowed: boolean;
  reasonCode: "OK" | "INTENT_REPLAY" | "INTENT_CACHE_CAPACITY_EXCEEDED";
  httpStatus: number;
  detail?: string;
}

interface PersistedIntentNonceSnapshot {
  schema: "aegis402-intent-nonces/v1";
  entries: Array<[string, number]>;
}

/**
 * Single-use nonce store for request intents with fail-closed capacity guard and optional
 * atomic disk persistence across process restarts. Entries live until the intent's own expiry
 * plus clock skew, after which the time check alone rejects the intent. Unexpired entries are
 * never evicted under flooding.
 */
export class RequestIntentNonceCache {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;
  private readonly persistencePath?: string;
  private readonly nowEpochSecondsFn: () => number;

  constructor(opts?: RequestIntentNonceCacheOptions) {
    this.maxEntries = Math.max(1, opts?.maxEntries ?? 50_000);
    this.persistencePath = isDiskPersistencePath(opts?.persistencePath)
      ? opts.persistencePath.trim()
      : undefined;
    this.nowEpochSecondsFn = opts?.nowEpochSecondsFn ?? (() => Math.floor(Date.now() / 1000));
    this.loadFromDiskIfConfigured();
  }

  private loadFromDiskIfConfigured(): void {
    if (!this.persistencePath) return;
    const snap = readJsonIfExistsSync<PersistedIntentNonceSnapshot>(this.persistencePath);
    if (!snap) return;
    if (snap.schema !== "aegis402-intent-nonces/v1" || !Array.isArray(snap.entries)) {
      throw new Error(`Invalid intent nonce persistence schema at '${this.persistencePath}'.`);
    }
    const nowSec = this.nowEpochSecondsFn();
    for (const pair of snap.entries) {
      if (
        Array.isArray(pair) &&
        pair.length === 2 &&
        typeof pair[0] === "string" &&
        typeof pair[1] === "number" &&
        Number.isFinite(pair[1]) &&
        pair[1] >= nowSec
      ) {
        this.entries.set(pair[0], pair[1]);
      }
    }
  }

  private persistSync(nowEpochSeconds: number): void {
    if (!this.persistencePath) return;
    this.sweep(nowEpochSeconds);
    const snapshot: PersistedIntentNonceSnapshot = {
      schema: "aegis402-intent-nonces/v1",
      entries: Array.from(this.entries.entries()),
    };
    writeJsonAtomicSync(this.persistencePath, snapshot);
  }

  static keyFor(boundKeyHex: string, nonce: string): string {
    return `${strip0x(boundKeyHex).toLowerCase()}:${nonce}`;
  }

  private sweep(nowEpochSeconds: number): number {
    let pruned = 0;
    for (const [k, exp] of this.entries) {
      if (exp < nowEpochSeconds) {
        this.entries.delete(k);
        pruned += 1;
      }
    }
    return pruned;
  }

  /**
   * Consumes a single-use intent nonce with explicit distinction between replay (409)
   * and fail-closed capacity saturation (503). Never evicts unexpired nonces.
   */
  consumeDetailed(
    key: string,
    expiresAtEpochSeconds: number,
    nowEpochSeconds: number,
  ): RequestIntentConsumeResult {
    const existing = this.entries.get(key);
    if (existing !== undefined && existing >= nowEpochSeconds) {
      return {
        allowed: false,
        reasonCode: "INTENT_REPLAY",
        httpStatus: 409,
        detail: "Request intent nonce was already used.",
      };
    }
    if (this.entries.size >= this.maxEntries) {
      this.sweep(nowEpochSeconds);
    }
    if (this.entries.size >= this.maxEntries) {
      return {
        allowed: false,
        reasonCode: "INTENT_CACHE_CAPACITY_EXCEEDED",
        httpStatus: 503,
        detail: `Fail-closed intent nonce store at capacity (${this.entries.size}/${this.maxEntries} unexpired entries); refusing to evict unexpired nonces before TTL.`,
      };
    }
    this.entries.set(key, expiresAtEpochSeconds + REQUEST_INTENT_CLOCK_SKEW_SECONDS);
    this.persistSync(nowEpochSeconds);
    return { allowed: true, reasonCode: "OK", httpStatus: 200 };
  }

  /** Returns false if the nonce was already used. Fails closed when the cache is full. */
  consume(key: string, expiresAtEpochSeconds: number, nowEpochSeconds: number): boolean {
    return this.consumeDetailed(key, expiresAtEpochSeconds, nowEpochSeconds).allowed;
  }

  has(key: string): boolean {
    return this.entries.has(key);
  }

  get size(): number {
    return this.entries.size;
  }
}
