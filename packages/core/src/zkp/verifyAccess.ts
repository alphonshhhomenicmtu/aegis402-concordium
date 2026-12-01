import crypto from "node:crypto";
import {
  AccountAddress,
  AttributesKeys,
  IdStatementBuilder,
  verifyIdstatement,
} from "@concordium/web-sdk";
import { AEGIS_ZKP_CHALLENGE_TTL_MS } from "../constants.js";
import {
  isDiskPersistencePath,
  readJsonIfExistsSync,
  writeJsonAtomicSync,
} from "../storage/atomicJsonStore.js";
import type {
  ZkpChallengeBinding,
  ZkpChallengePolicy,
  ZkpPresentationSubmission,
  ZkpVerificationResult,
} from "../types.js";

export const DEFAULT_ZKP_CHALLENGE_TTL_MS = AEGIS_ZKP_CHALLENGE_TTL_MS;
const DEFAULT_CHALLENGE_TTL_MS = DEFAULT_ZKP_CHALLENGE_TTL_MS;
const DEFAULT_MAX_ACTIVE_CHALLENGES = 5_000;
const DEFAULT_MAX_CONSUMED_CHALLENGES = 10_000;
const CLOCK_SKEW_TOLERANCE_MS = 5_000;

interface PersistedConsumedChallengesSnapshot {
  schema: "aegis402-zkp-consumed/v1";
  entries: Array<[string, number]>;
}

/**
 * Comprehensive OFAC/international sanctions ISO-3166-1 alpha-2 country denylist.
 */
export const DEFAULT_SANCTIONED_JURISDICTIONS = ["KP", "IR", "SY", "CU", "RU"] as const;

export const EU_ISO3166_MEMBERS = [
  "AT",
  "BE",
  "BG",
  "CY",
  "CZ",
  "DE",
  "DK",
  "EE",
  "ES",
  "FI",
  "FR",
  "GR",
  "HR",
  "HU",
  "IE",
  "IT",
  "LT",
  "LU",
  "LV",
  "MT",
  "NL",
  "PL",
  "PT",
  "RO",
  "SE",
  "SI",
  "SK",
] as const;

export function isValidIso3166Alpha2(code: unknown): code is string {
  return typeof code === "string" && /^[A-Z]{2}$/.test(code.trim().toUpperCase());
}

export function normalizeJurisdictionList(codes?: readonly string[]): string[] | undefined {
  if (!codes || codes.length === 0) return undefined;
  const out = new Set<string>();
  for (const raw of codes) {
    if (typeof raw !== "string") {
      throw new Error("Jurisdiction code must be a 2-letter ISO-3166-1 alpha-2 string");
    }
    const upper = raw.trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(upper)) {
      throw new Error(`Invalid ISO-3166-1 alpha-2 jurisdiction code '${raw}'`);
    }
    out.add(upper);
  }
  return Array.from(out).sort();
}

function computeBindingContextHash(ctx?: ZkpChallengeBinding): string | undefined {
  if (!ctx) return undefined;
  const normalized: Record<string, string> = {};
  if (ctx.sessionId) normalized.sessionId = ctx.sessionId.trim();
  if (ctx.resourcePath) normalized.resourcePath = ctx.resourcePath.trim();
  if (ctx.agentAddress) normalized.agentAddress = ctx.agentAddress.trim().toLowerCase();
  if (ctx.expectedHolderAccount) normalized.expectedHolderAccount = ctx.expectedHolderAccount.trim();
  if (Object.keys(normalized).length === 0) return undefined;
  const sortedEntries = Object.entries(normalized).sort(([a], [b]) => a.localeCompare(b));
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(Object.fromEntries(sortedEntries)), "utf8")
    .digest("hex");
}

/**
 * Digest the wallet must sign. Covers the one-time challenge (the nonce), the
 * request path, and the age/jurisdiction claims. A signature over any other bytes is rejected.
 */
export function computeWalletZkpBindingDigest(params: {
  challengeId: string;
  challengeHex: string;
  holderAccount: string;
  provesMinAge: number;
  provesEuResidency: boolean;
  countryOfResidence?: string;
  nationality?: string;
  sessionId?: string;
  resourcePath?: string;
  agentAddress?: string;
  network: string;
}): string {
  const payload = {
    agentAddress: params.agentAddress?.trim().toLowerCase() ?? "",
    challengeHex: params.challengeHex.toLowerCase(),
    challengeId: params.challengeId,
    countryOfResidence: params.countryOfResidence?.trim().toUpperCase() ?? "",
    holderAccount: params.holderAccount,
    nationality: params.nationality?.trim().toUpperCase() ?? "",
    network: params.network,
    provesEuResidency: params.provesEuResidency,
    provesMinAge: params.provesMinAge,
    resourcePath: params.resourcePath?.trim() ?? "",
    sessionId: params.sessionId?.trim() ?? "",
  };
  return crypto.createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex");
}

function computeCanonicalFixtureDigest(params: {
  challengeId: string;
  challengeHex: string;
  holderAccount: string;
  provesMinAge: number;
  provesEuResidency: boolean;
  countryOfResidence?: string;
  nationality?: string;
  sessionId?: string;
  resourcePath?: string;
  agentAddress?: string;
}): string {
  const basePayload: Record<string, unknown> = {
    challengeId: params.challengeId,
    challengeHex: params.challengeHex.toLowerCase(),
    holderAccount: params.holderAccount,
    provesMinAge: params.provesMinAge,
    provesEuResidency: params.provesEuResidency,
  };
  if (params.countryOfResidence !== undefined) {
    basePayload.countryOfResidence = params.countryOfResidence.trim().toUpperCase();
  }
  if (params.nationality !== undefined) {
    basePayload.nationality = params.nationality.trim().toUpperCase();
  }
  if (params.sessionId !== undefined) {
    basePayload.sessionId = params.sessionId.trim();
  }
  if (params.resourcePath !== undefined) {
    basePayload.resourcePath = params.resourcePath.trim();
  }
  if (params.agentAddress !== undefined) {
    basePayload.agentAddress = params.agentAddress.trim().toLowerCase();
  }
  return crypto.createHash("sha256").update(JSON.stringify(basePayload), "utf8").digest("hex");
}

export interface ZkpVerifyAccessGateOptions {
  nowFn?: () => number;
  maxActiveChallenges?: number;
  maxConsumedChallenges?: number;
  defaultBlockedJurisdictions?: readonly string[];
  defaultAllowedJurisdictions?: readonly string[];
  /** Optional on-disk JSON file path for durable consumed-challenge replay protection across restarts. */
  persistencePath?: string;
  /**
   * Trust anchor for `wallet-zkp` presentations: returns the Ed25519 verify keys (hex) that
   * are authorized to attest for `holderAccount` (for example its on-chain account credential
   * keys, or a pinned identity-verifier key). When unset, or when the presented key is not
   * listed, `wallet-zkp` presentations fail closed. A signature by a key the submitter picked
   * on its own proves nothing about age or residency.
   */
  resolveTrustedWalletSignerKeys?: (holderAccount: string) => readonly string[] | undefined;
}

export class ZkpVerifyAccessGate {
  private readonly challenges = new Map<string, ZkpChallengePolicy>();
  private readonly consumedChallenges = new Map<string, number>(); // challengeId -> expiresAtMs
  private readonly nowFn: () => number;
  private readonly maxActiveChallenges: number;
  private readonly maxConsumedChallenges: number;
  private readonly defaultBlockedJurisdictions?: string[];
  private readonly defaultAllowedJurisdictions?: string[];
  private readonly persistencePath?: string;
  private readonly resolveTrustedWalletSignerKeys?: (
    holderAccount: string,
  ) => readonly string[] | undefined;

  constructor(nowFnOrOpts: (() => number) | ZkpVerifyAccessGateOptions = Date.now) {
    if (typeof nowFnOrOpts === "function") {
      this.nowFn = nowFnOrOpts;
      this.maxActiveChallenges = DEFAULT_MAX_ACTIVE_CHALLENGES;
      this.maxConsumedChallenges = DEFAULT_MAX_CONSUMED_CHALLENGES;
    } else {
      this.nowFn = nowFnOrOpts.nowFn ?? Date.now;
      this.maxActiveChallenges = Math.max(1, nowFnOrOpts.maxActiveChallenges ?? DEFAULT_MAX_ACTIVE_CHALLENGES);
      this.maxConsumedChallenges = Math.max(
        1,
        nowFnOrOpts.maxConsumedChallenges ?? DEFAULT_MAX_CONSUMED_CHALLENGES,
      );
      this.defaultBlockedJurisdictions = normalizeJurisdictionList(
        nowFnOrOpts.defaultBlockedJurisdictions,
      );
      this.defaultAllowedJurisdictions = normalizeJurisdictionList(
        nowFnOrOpts.defaultAllowedJurisdictions,
      );
      this.persistencePath = isDiskPersistencePath(nowFnOrOpts.persistencePath)
        ? nowFnOrOpts.persistencePath.trim()
        : undefined;
      this.resolveTrustedWalletSignerKeys = nowFnOrOpts.resolveTrustedWalletSignerKeys;
    }
    this.loadConsumedFromDiskIfConfigured();
  }

  private loadConsumedFromDiskIfConfigured(): void {
    if (!this.persistencePath) return;
    const snap = readJsonIfExistsSync<PersistedConsumedChallengesSnapshot>(this.persistencePath);
    if (!snap) return;
    if (snap.schema !== "aegis402-zkp-consumed/v1" || !Array.isArray(snap.entries)) {
      throw new Error(`Invalid ZKP consumed-challenges persistence schema at '${this.persistencePath}'.`);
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
        this.consumedChallenges.set(pair[0], pair[1]);
      }
    }
  }

  private persistConsumedSync(nowMs: number): void {
    if (!this.persistencePath) return;
    this.pruneExpiredConsumed(nowMs);
    writeJsonAtomicSync(this.persistencePath, {
      schema: "aegis402-zkp-consumed/v1",
      entries: Array.from(this.consumedChallenges.entries()),
    } satisfies PersistedConsumedChallengesSnapshot);
  }

  getActiveChallengeCount(): number {
    return this.challenges.size;
  }

  getConsumedChallengeCount(): number {
    return this.consumedChallenges.size;
  }

  private pruneExpiredConsumed(nowMs: number): void {
    for (const [cid, expMs] of this.consumedChallenges) {
      if (expMs <= nowMs) {
        this.consumedChallenges.delete(cid);
      }
    }
  }

  private pruneAndBoundStores(nowMs: number): void {
    // Only prune EXPIRED consumed challenges; NEVER evict unexpired consumed challenges!
    this.pruneExpiredConsumed(nowMs);

    // Prune expired active challenges first, then cap unredeemed active challenges (evicting
    // an unredeemed challenge fails closed with CHALLENGE_UNKNOWN).
    for (const [cid, pol] of this.challenges) {
      const exp = Date.parse(pol.expiresAtUtc);
      if (Number.isFinite(exp) && exp <= nowMs) {
        this.challenges.delete(cid);
      }
    }
    while (this.challenges.size >= this.maxActiveChallenges) {
      const oldest = this.challenges.keys().next().value;
      if (oldest === undefined) break;
      this.challenges.delete(oldest);
    }
  }

  /**
   * Issues a replay-safe, context-bound zero-knowledge identity statement challenge using
   * Concordium's `IdStatementBuilder` and validates it with `verifyIdstatement`.
   */
  issueChallenge(params?: {
    minAge?: number;
    requireEuResidency?: boolean;
    allowedJurisdictions?: readonly string[];
    blockedJurisdictions?: readonly string[];
    enforceSanctionsDenylist?: boolean;
    bindingContext?: ZkpChallengeBinding;
    ttlMs?: number;
  }): ZkpChallengePolicy {
    const minAge = params?.minAge ?? 18;
    if (!Number.isInteger(minAge) || minAge < 0 || minAge > 120) {
      throw new Error(`Invalid ZKP minAge '${minAge}': must be an integer between 0 and 120.`);
    }
    const ttlMs = params?.ttlMs ?? DEFAULT_CHALLENGE_TTL_MS;
    if (!Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > 86_400_000) {
      throw new Error(`Invalid ZKP challenge ttlMs '${ttlMs}': must be in (0, 86400000].`);
    }

    const requireEuResidency = params?.requireEuResidency ?? false;
    const allowedJurisdictions =
      params?.allowedJurisdictions !== undefined
        ? normalizeJurisdictionList(params.allowedJurisdictions)
        : this.defaultAllowedJurisdictions;
    const blockedJurisdictions =
      params?.blockedJurisdictions !== undefined
        ? normalizeJurisdictionList(params.blockedJurisdictions)
        : params?.enforceSanctionsDenylist
          ? normalizeJurisdictionList(DEFAULT_SANCTIONED_JURISDICTIONS)
          : this.defaultBlockedJurisdictions;

    const builder = new IdStatementBuilder();
    if (minAge > 0) {
      builder.addMinimumAge(minAge);
    }

    // Concordium IdStatementBuilder permits at most 1 statement per attribute tag.
    // Harmonize EU residency / countryOfResidence allowlist with sanctions denylist cleanly.
    const blockedSet = new Set(blockedJurisdictions ?? []);
    if (requireEuResidency || (allowedJurisdictions && allowedJurisdictions.length > 0)) {
      let baseAllowed = allowedJurisdictions ? [...allowedJurisdictions] : [...EU_ISO3166_MEMBERS];
      if (requireEuResidency && allowedJurisdictions) {
        const euSet = new Set<string>(EU_ISO3166_MEMBERS);
        baseAllowed = baseAllowed.filter((c) => euSet.has(c));
      }
      const effectiveAllowed = baseAllowed.filter((c) => !blockedSet.has(c));
      if (effectiveAllowed.length === 0) {
        throw new Error(
          "Jurisdiction policy conflict: effective allowed countryOfResidence set is empty after exclusions.",
        );
      }
      builder.addMembership(AttributesKeys.countryOfResidence, effectiveAllowed);
    } else if (blockedJurisdictions && blockedJurisdictions.length > 0) {
      builder.addNonMembership(AttributesKeys.countryOfResidence, blockedJurisdictions);
    }

    if (blockedJurisdictions && blockedJurisdictions.length > 0) {
      builder.addNonMembership(AttributesKeys.nationality, blockedJurisdictions);
    }

    const statement = builder.getStatement();
    verifyIdstatement(statement);

    const nowMs = this.nowFn();
    this.pruneAndBoundStores(nowMs);

    const challengeId = `zkp_${crypto.randomUUID()}`;
    const randomEntropy = crypto.randomBytes(32);
    const contextHashHex = computeBindingContextHash(params?.bindingContext);
    const challengeHex = contextHashHex
      ? crypto
          .createHash("sha256")
          .update(randomEntropy)
          .update(Buffer.from(contextHashHex, "hex"))
          .digest("hex")
      : randomEntropy.toString("hex");

    const policy: ZkpChallengePolicy = {
      challengeId,
      challengeHex,
      minAge,
      requireEuResidency,
      ...(allowedJurisdictions ? { allowedJurisdictions } : {}),
      ...(blockedJurisdictions ? { blockedJurisdictions } : {}),
      ...(params?.bindingContext ? { bindingContext: { ...params.bindingContext } } : {}),
      ...(contextHashHex ? { contextHashHex } : {}),
      issuedAtUtc: new Date(nowMs).toISOString(),
      expiresAtUtc: new Date(nowMs + ttlMs).toISOString(),
      statementJson: statement as unknown[],
    };
    this.challenges.set(challengeId, policy);
    return policy;
  }

  /**
   * Builds a deterministic presentation payload for automated tests / headless agents
   * (labelled explicitly `deterministic-verifier-fixture` instead of spoofing hardware wallet ZKP).
   */
  buildDeterministicFixturePresentation(params: {
    policy: ZkpChallengePolicy;
    holderAccount: string;
    provesMinAge?: number;
    provesEuResidency?: boolean;
    countryOfResidence?: string;
    nationality?: string;
    sessionId?: string;
    resourcePath?: string;
    agentAddress?: string;
  }): ZkpPresentationSubmission {
    const provesMinAge = params.provesMinAge ?? params.policy.minAge;
    const provesEuResidency = params.provesEuResidency ?? params.policy.requireEuResidency;
    const sessionId = params.sessionId ?? params.policy.bindingContext?.sessionId;
    const resourcePath = params.resourcePath ?? params.policy.bindingContext?.resourcePath;
    const agentAddress = params.agentAddress ?? params.policy.bindingContext?.agentAddress;
    const countryOfResidence = params.countryOfResidence?.trim().toUpperCase();
    const nationality = params.nationality?.trim().toUpperCase();

    const presentationDigestHex = computeCanonicalFixtureDigest({
      challengeId: params.policy.challengeId,
      challengeHex: params.policy.challengeHex,
      holderAccount: params.holderAccount,
      provesMinAge,
      provesEuResidency,
      countryOfResidence,
      nationality,
      sessionId,
      resourcePath,
      agentAddress,
    });

    return {
      challengeId: params.policy.challengeId,
      challengeHex: params.policy.challengeHex,
      holderAccount: params.holderAccount,
      credentialId: `cred_${presentationDigestHex.slice(0, 16)}`,
      provesMinAge,
      provesEuResidency,
      ...(countryOfResidence !== undefined ? { countryOfResidence } : {}),
      ...(nationality !== undefined ? { nationality } : {}),
      ...(sessionId !== undefined ? { sessionId } : {}),
      ...(resourcePath !== undefined ? { resourcePath } : {}),
      ...(agentAddress !== undefined ? { agentAddress } : {}),
      network: "testnet",
      issuerId: "Concordium Testnet Identity Provider",
      presentationDigestHex,
      mode: "deterministic-verifier-fixture",
    };
  }

  /**
   * Validates ZKP policy well-formedness, expiry, anti-replay, session/holder freshness binding,
   * cryptographic commitment integrity, ISO-3166 jurisdiction rules, and age thresholds.
   */
  verifyPresentation(
    submission: ZkpPresentationSubmission,
    opts?: { consumeChallenge?: boolean; expectedContext?: ZkpChallengeBinding },
  ): ZkpVerificationResult {
    const nowMs = this.nowFn();
    const verifiedAtUtc = new Date(nowMs).toISOString();

    if (!submission || typeof submission !== "object" || typeof submission.challengeId !== "string") {
      return {
        valid: false,
        reasonCode: "ERR_INVALID_PROOF",
        errorCode: "ERR_INVALID_PROOF",
        detail: "Malformed ZKP presentation submission payload.",
        verifiedAtUtc,
        statementValid: false,
      };
    }

    this.pruneExpiredConsumed(nowMs);
    if (this.consumedChallenges.has(submission.challengeId)) {
      return {
        valid: false,
        reasonCode: "CHALLENGE_REPLAYED",
        errorCode: "ERR_REPLAY",
        detail: `Challenge '${submission.challengeId}' has already been redeemed.`,
        verifiedAtUtc,
        statementValid: false,
      };
    }

    const policy = this.challenges.get(submission.challengeId);
    if (!policy) {
      return {
        valid: false,
        reasonCode: "CHALLENGE_UNKNOWN",
        errorCode: "ERR_INVALID_PROOF",
        detail: `Unknown ZKP challengeId '${submission.challengeId}'.`,
        verifiedAtUtc,
        statementValid: false,
      };
    }

    const issuedMs = Date.parse(policy.issuedAtUtc);
    const expiresMs = Date.parse(policy.expiresAtUtc);
    if (!Number.isFinite(expiresMs) || nowMs > expiresMs || nowMs < issuedMs - CLOCK_SKEW_TOLERANCE_MS) {
      return {
        valid: false,
        reasonCode: "CHALLENGE_EXPIRED",
        errorCode: "ERR_EXPIRED",
        detail: `Challenge '${submission.challengeId}' expired at ${policy.expiresAtUtc}.`,
        verifiedAtUtc,
        statementValid: false,
      };
    }

    if (
      typeof submission.challengeHex !== "string" ||
      submission.challengeHex.toLowerCase() !== policy.challengeHex.toLowerCase()
    ) {
      return {
        valid: false,
        reasonCode: "CHALLENGE_MISMATCH",
        errorCode: "ERR_INVALID_PROOF",
        detail: "Submitted presentation challengeHex does not match issued challenge.",
        verifiedAtUtc,
        statementValid: false,
      };
    }

    let statementValid = false;
    try {
      statementValid = verifyIdstatement(policy.statementJson as never);
    } catch (err) {
      return {
        valid: false,
        reasonCode: "STATEMENT_INVALID",
        errorCode: "ERR_INVALID_PROOF",
        detail: err instanceof Error ? err.message : "Invalid Concordium ID statement",
        verifiedAtUtc,
        statementValid: false,
      };
    }
    if (!statementValid) {
      return {
        valid: false,
        reasonCode: "STATEMENT_INVALID",
        errorCode: "ERR_INVALID_PROOF",
        detail: "Concordium ID statement failed structural verification.",
        verifiedAtUtc,
        statementValid: false,
      };
    }

    try {
      AccountAddress.fromBase58(submission.holderAccount);
    } catch {
      return {
        valid: false,
        reasonCode: "INVALID_HOLDER_ACCOUNT",
        errorCode: "ERR_INVALID_PROOF",
        detail: `Invalid Base58 Concordium holderAccount '${submission.holderAccount}'.`,
        verifiedAtUtc,
        statementValid,
      };
    }

    // Cross-session & cross-holder proof freshness binding checks
    if (policy.bindingContext?.sessionId) {
      if (
        submission.sessionId !== policy.bindingContext.sessionId ||
        (opts?.expectedContext !== undefined &&
          opts.expectedContext.sessionId !== policy.bindingContext.sessionId)
      ) {
        return {
          valid: false,
          reasonCode: "ERR_REPLAY",
          errorCode: "ERR_REPLAY",
          detail: `Cross-session ZKP proof replay blocked: challenge bound to session '${policy.bindingContext.sessionId}', presented in '${opts?.expectedContext?.sessionId ?? submission.sessionId ?? "unbound"}'.`,
          verifiedAtUtc,
          statementValid,
        };
      }
    } else if (
      opts?.expectedContext?.sessionId &&
      submission.sessionId !== opts.expectedContext.sessionId
    ) {
      return {
        valid: false,
        reasonCode: "ERR_REPLAY",
        errorCode: "ERR_REPLAY",
        detail: `Cross-session ZKP proof replay blocked: expected sessionId '${opts.expectedContext.sessionId}', got '${submission.sessionId ?? "none"}'.`,
        verifiedAtUtc,
        statementValid,
      };
    }

    if (policy.bindingContext?.resourcePath) {
      if (
        submission.resourcePath !== policy.bindingContext.resourcePath ||
        (opts?.expectedContext?.resourcePath !== undefined &&
          opts.expectedContext.resourcePath !== policy.bindingContext.resourcePath)
      ) {
        return {
          valid: false,
          reasonCode: "ERR_REPLAY",
          errorCode: "ERR_REPLAY",
          detail: `Cross-endpoint ZKP proof replay blocked: challenge bound to '${policy.bindingContext.resourcePath}', presented on '${opts?.expectedContext?.resourcePath ?? submission.resourcePath ?? "unbound"}'.`,
          verifiedAtUtc,
          statementValid,
        };
      }
    } else if (
      opts?.expectedContext?.resourcePath &&
      submission.resourcePath !== undefined &&
      submission.resourcePath !== opts.expectedContext.resourcePath
    ) {
      return {
        valid: false,
        reasonCode: "ERR_REPLAY",
        errorCode: "ERR_REPLAY",
        detail: `Cross-endpoint ZKP proof replay blocked: expected resource '${opts.expectedContext.resourcePath}', got '${submission.resourcePath}'.`,
        verifiedAtUtc,
        statementValid,
      };
    }

    const boundAgent =
      policy.bindingContext?.agentAddress ??
      (submission.agentAddress !== undefined ? opts?.expectedContext?.agentAddress : undefined);
    if (boundAgent) {
      const actualAgent = opts?.expectedContext?.agentAddress ?? submission.agentAddress ?? "";
      if (
        (submission.agentAddress ?? "").toLowerCase() !== boundAgent.toLowerCase() ||
        actualAgent.toLowerCase() !== boundAgent.toLowerCase()
      ) {
        return {
          valid: false,
          reasonCode: "ERR_REPLAY",
          errorCode: "ERR_REPLAY",
          detail: `Cross-agent ZKP proof replay blocked: challenge bound to '${boundAgent}', presented by '${actualAgent || "none"}'.`,
          verifiedAtUtc,
          statementValid,
        };
      }
    }

    const boundHolder = policy.bindingContext?.expectedHolderAccount;
    const runtimeHolder = opts?.expectedContext?.expectedHolderAccount;
    if (
      (boundHolder && submission.holderAccount !== boundHolder) ||
      (runtimeHolder && submission.holderAccount !== runtimeHolder) ||
      (boundHolder && runtimeHolder && boundHolder !== runtimeHolder)
    ) {
      return {
        valid: false,
        reasonCode: "ERR_REPLAY",
        errorCode: "ERR_REPLAY",
        detail: `ZKP holderAccount '${submission.holderAccount}' does not match accountable owner '${runtimeHolder ?? boundHolder}'.`,
        verifiedAtUtc,
        statementValid,
      };
    }

    // Cryptographic digest & proof mode integrity verification (before trusting attribute claims)
    if (
      typeof submission.presentationDigestHex !== "string" ||
      !/^[0-9a-f]{64}$/i.test(submission.presentationDigestHex)
    ) {
      return {
        valid: false,
        reasonCode: "STATEMENT_INVALID",
        errorCode: "ERR_INVALID_PROOF",
        detail: "Presentation digest must be a 64-character SHA-256 hex string.",
        verifiedAtUtc,
        statementValid,
      };
    }

    if (submission.mode === "deterministic-verifier-fixture") {
      const expectedDigest = computeCanonicalFixtureDigest({
        challengeId: submission.challengeId,
        challengeHex: submission.challengeHex,
        holderAccount: submission.holderAccount,
        provesMinAge: submission.provesMinAge,
        provesEuResidency: submission.provesEuResidency,
        countryOfResidence: submission.countryOfResidence,
        nationality: submission.nationality,
        sessionId: submission.sessionId,
        resourcePath: submission.resourcePath,
        agentAddress: submission.agentAddress,
      });
      if (expectedDigest !== submission.presentationDigestHex.toLowerCase()) {
        return {
          valid: false,
          reasonCode: "ERR_INVALID_PROOF",
          errorCode: "ERR_INVALID_PROOF",
          detail:
            "Simulated fixture digest mismatch. This mode is not a Concordium wallet proof.",
          verifiedAtUtc,
          statementValid,
        };
      }
    } else if (submission.mode === "wallet-zkp") {
      const boundDigest = computeWalletZkpBindingDigest({
        challengeId: submission.challengeId,
        challengeHex: submission.challengeHex,
        holderAccount: submission.holderAccount,
        provesMinAge: submission.provesMinAge,
        provesEuResidency: submission.provesEuResidency,
        countryOfResidence: submission.countryOfResidence,
        nationality: submission.nationality,
        sessionId: submission.sessionId,
        resourcePath: submission.resourcePath,
        agentAddress: submission.agentAddress,
        network: submission.network,
      });
      if (submission.presentationDigestHex.toLowerCase() !== boundDigest) {
        return {
          valid: false,
          reasonCode: "ERR_INVALID_PROOF",
          errorCode: "ERR_INVALID_PROOF",
          detail:
            "wallet-zkp digest is not bound to the challenge, request path, age, and jurisdiction.",
          verifiedAtUtc,
          statementValid,
        };
      }
      if (
        typeof submission.signerPublicKeyHex !== "string" ||
        !/^[0-9a-f]{64}$/i.test(submission.signerPublicKeyHex)
      ) {
        return {
          valid: false,
          reasonCode: "ERR_INVALID_PROOF",
          errorCode: "ERR_INVALID_PROOF",
          detail: "wallet-zkp requires the 32-byte Ed25519 signer public key.",
          verifiedAtUtc,
          statementValid,
        };
      }
      if (
        typeof submission.signatureHex !== "string" ||
        !/^[0-9a-f]{128}$/i.test(submission.signatureHex)
      ) {
        return {
          valid: false,
          reasonCode: "ERR_INVALID_PROOF",
          errorCode: "ERR_INVALID_PROOF",
          detail: "wallet-zkp mode requires a valid 64-byte Ed25519 cryptographic proof signature.",
          verifiedAtUtc,
          statementValid,
        };
      }
      const trustedKeys = (() => {
        try {
          return this.resolveTrustedWalletSignerKeys?.(submission.holderAccount) ?? [];
        } catch {
          return [];
        }
      })();
      const presentedKey = submission.signerPublicKeyHex.toLowerCase();
      if (!trustedKeys.some((k) => typeof k === "string" && k.toLowerCase() === presentedKey)) {
        return {
          valid: false,
          reasonCode: "UNTRUSTED_ZKP_SIGNER",
          errorCode: "ERR_INVALID_PROOF",
          detail: `wallet-zkp signer key is not a trusted attestation key for holder '${submission.holderAccount}'.`,
          verifiedAtUtc,
          statementValid,
        };
      }
      try {
        const pubBytes = Buffer.from(submission.signerPublicKeyHex, "hex");
        const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
        const pubKeyObj = crypto.createPublicKey({
          key: Buffer.concat([spkiPrefix, pubBytes]),
          format: "der",
          type: "spki",
        });
        const verified = crypto.verify(
          null,
          Buffer.from(boundDigest, "hex"),
          pubKeyObj,
          Buffer.from(submission.signatureHex, "hex"),
        );
        if (!verified) {
          return {
            valid: false,
            reasonCode: "ERR_INVALID_PROOF",
            errorCode: "ERR_INVALID_PROOF",
            detail: "wallet-zkp Ed25519 presentation signature failed verification.",
            verifiedAtUtc,
            statementValid,
          };
        }
      } catch {
        return {
          valid: false,
          reasonCode: "ERR_INVALID_PROOF",
          errorCode: "ERR_INVALID_PROOF",
          detail: "Invalid wallet-zkp signerPublicKeyHex or signature encoding.",
          verifiedAtUtc,
          statementValid,
        };
      }
    } else {
      return {
        valid: false,
        reasonCode: "ERR_INVALID_PROOF",
        errorCode: "ERR_INVALID_PROOF",
        detail: "Unsupported ZKP presentation mode.",
        verifiedAtUtc,
        statementValid,
      };
    }

    // Age threshold verification (>=18 / >=21 / custom)
    if (
      typeof submission.provesMinAge !== "number" ||
      !Number.isFinite(submission.provesMinAge) ||
      submission.provesMinAge < policy.minAge
    ) {
      return {
        valid: false,
        reasonCode: "MIN_AGE_NOT_MET",
        errorCode: "ERR_UNDERAGE",
        detail: `Presented ZKP age proof (${submission.provesMinAge}) is below policy floor (>= ${policy.minAge}).`,
        verifiedAtUtc,
        statementValid,
      };
    }

    // Jurisdiction allowlist / OFAC sanctions denylist verification
    const residence = submission.countryOfResidence?.trim().toUpperCase();
    const nationality = submission.nationality?.trim().toUpperCase();

    if (residence !== undefined && !isValidIso3166Alpha2(residence)) {
      return {
        valid: false,
        reasonCode: "ERR_JURISDICTION_BLOCKED",
        errorCode: "ERR_JURISDICTION_BLOCKED",
        detail: `Invalid ISO-3166-1 alpha-2 countryOfResidence '${submission.countryOfResidence}'.`,
        verifiedAtUtc,
        statementValid,
      };
    }
    if (nationality !== undefined && !isValidIso3166Alpha2(nationality)) {
      return {
        valid: false,
        reasonCode: "ERR_JURISDICTION_BLOCKED",
        errorCode: "ERR_JURISDICTION_BLOCKED",
        detail: `Invalid ISO-3166-1 alpha-2 nationality '${submission.nationality}'.`,
        verifiedAtUtc,
        statementValid,
      };
    }

    if (policy.blockedJurisdictions && policy.blockedJurisdictions.length > 0) {
      const blocked = new Set(policy.blockedJurisdictions);
      if (!residence) {
        return {
          valid: false,
          reasonCode: "ERR_JURISDICTION_BLOCKED",
          errorCode: "ERR_JURISDICTION_BLOCKED",
          detail: "Policy requires non-membership proof for sanctioned jurisdictions (missing countryOfResidence).",
          verifiedAtUtc,
          statementValid,
        };
      }
      if (blocked.has(residence) || (nationality && blocked.has(nationality))) {
        const hit = blocked.has(residence) ? residence : nationality;
        return {
          valid: false,
          reasonCode: "ERR_JURISDICTION_BLOCKED",
          errorCode: "ERR_JURISDICTION_BLOCKED",
          detail: `Jurisdiction '${hit}' is blocked under active sanctions/denylist policy.`,
          verifiedAtUtc,
          statementValid,
        };
      }
    }

    if (policy.allowedJurisdictions && policy.allowedJurisdictions.length > 0) {
      const allowed = new Set(policy.allowedJurisdictions);
      if (!residence || !allowed.has(residence)) {
        return {
          valid: false,
          reasonCode: "ERR_JURISDICTION_BLOCKED",
          errorCode: "ERR_JURISDICTION_BLOCKED",
          detail: `Country of residence '${residence ?? "missing"}' is not in the permitted jurisdiction allowlist.`,
          verifiedAtUtc,
          statementValid,
        };
      }
    }

    if (policy.requireEuResidency && !submission.provesEuResidency) {
      return {
        valid: false,
        reasonCode: "EU_RESIDENCY_NOT_MET",
        errorCode: "ERR_JURISDICTION_BLOCKED",
        detail: "Policy requires EU residency ZKP proof via addEUResidency().",
        verifiedAtUtc,
        statementValid,
      };
    }

    if (opts?.consumeChallenge ?? true) {
      this.pruneExpiredConsumed(nowMs);
      if (this.consumedChallenges.size >= this.maxConsumedChallenges) {
        return {
          valid: false,
          reasonCode: "ERR_REPLAY",
          errorCode: "ERR_REPLAY",
          detail: `Fail-closed ZKP consumed-challenge store at capacity (${this.consumedChallenges.size}/${this.maxConsumedChallenges} unexpired entries); refusing to evict unexpired challenges before TTL.`,
          verifiedAtUtc,
          statementValid,
        };
      }
      this.challenges.delete(submission.challengeId);
      this.consumedChallenges.set(submission.challengeId, expiresMs);
      this.persistConsumedSync(nowMs);
    }

    const simulated = submission.mode === "deterministic-verifier-fixture";
    const policyNote = `minAge >= ${policy.minAge}${policy.requireEuResidency ? ", EU residency" : ""}${policy.blockedJurisdictions?.length ? ", sanctions-screened" : ""}`;
    return {
      valid: true,
      reasonCode: "VERIFIED",
      detail: simulated
        ? `Simulated fixture presentation (${policyNote}). Not a Concordium wallet identity proof.`
        : `Verified wallet-zkp signature bound to challenge, request, age, and jurisdiction (${policyNote}).`,
      verifiedAtUtc,
      statementValid: true,
      proofDigestHex: submission.presentationDigestHex,
      attestation: simulated ? "simulated-fixture" : "wallet-zkp",
    };
  }
}
