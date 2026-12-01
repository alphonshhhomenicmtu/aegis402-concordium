import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  Aegis402FirewallEngine,
  ARTICLE12_FIELD_MAPPING,
  ARTICLE12_GENESIS_HASH,
  Article12AuditLedger,
  BoundedReplayCache,
  buildArticle12AuditRecord,
  buildRequestIntentMessage,
  buildSponsoredCcdPaymentPayload,
  createInMemoryEd25519ConcordiumAccount,
  createMatchedTrustedAgentScenario,
  createOfflineFacilitatorSigner,
  DEFAULT_REPLAY_CACHE_TTL_MS,
  DEFAULT_ZKP_CHALLENGE_TTL_MS,
  makeTestnetFixtureAddress,
  REQUEST_INTENT_CLOCK_SKEW_SECONDS,
  REQUEST_INTENT_MAX_LIFETIME_SECONDS,
  RequestIntentNonceCache,
  SERVER_MAX_TIMEOUT_SECONDS,
  verifyArticle12Chain,
  verifyArticle12RecordIntegrity,
  verifyRequestIntent,
  ZkpVerifyAccessGate,
} from "@aegis402/core";

const tempDirs: string[] = [];

function makeTempStateDir(prefix = "aegis402-hardening-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Judge Audit Hardening — Durable Replay Protection, Reconciled Windows & Art. 12 Hash Chain", () => {
  it("prevents cache-flooding eviction in BoundedReplayCache, RequestIntentNonceCache, and ZkpVerifyAccessGate", () => {
    let nowMs = 1_750_000_000_000;
    const nowSec = () => Math.floor(nowMs / 1000);

    // 1. Payment replay cache fails closed on flood without evicting unexpired keys
    const replayCache = new BoundedReplayCache({
      maxEntries: 2,
      ttlMs: 120_000,
      nowFn: () => nowMs,
    });
    expect(replayCache.tryAcquire(["tx:victim"]).allowed).toBe(true);
    replayCache.commit(["tx:victim"]);
    expect(replayCache.tryAcquire(["tx:other"]).allowed).toBe(true);
    replayCache.commit(["tx:other"]);

    for (let i = 0; i < 20; i += 1) {
      const flood = replayCache.tryAcquire([`tx:flood-${i}`]);
      expect(flood.allowed).toBe(false);
      expect(flood.reasonCode).toBe("REPLAY_CACHE_CAPACITY_EXCEEDED");
      expect(flood.httpStatus).toBe(503);
    }
    // Victim's unexpired key was NEVER evicted
    const victimReplay = replayCache.tryAcquire(["tx:victim"]);
    expect(victimReplay.allowed).toBe(false);
    expect(victimReplay.reasonCode).toBe("ERR_REPLAY");
    expect(victimReplay.httpStatus).toBe(409);

    // 2. RequestIntentNonceCache fails closed on flood without evicting unexpired nonces
    const intentCache = new RequestIntentNonceCache({
      maxEntries: 2,
      nowEpochSecondsFn: nowSec,
    });
    const exp = nowSec() + 120;
    expect(intentCache.consumeDetailed("pub:victim", exp, nowSec()).allowed).toBe(true);
    expect(intentCache.consumeDetailed("pub:other", exp, nowSec()).allowed).toBe(true);
    const intentFlood = intentCache.consumeDetailed("pub:flood", exp, nowSec());
    expect(intentFlood.allowed).toBe(false);
    expect(intentFlood.reasonCode).toBe("INTENT_CACHE_CAPACITY_EXCEEDED");
    expect(intentFlood.httpStatus).toBe(503);
    // Victim nonce is still rejected as INTENT_REPLAY (409)
    const intentReplay = intentCache.consumeDetailed("pub:victim", exp, nowSec());
    expect(intentReplay.allowed).toBe(false);
    expect(intentReplay.reasonCode).toBe("INTENT_REPLAY");
    expect(intentReplay.httpStatus).toBe(409);

    // After expiresAt + clock skew elapses, expired entries sweep and new inserts succeed
    nowMs += (120 + REQUEST_INTENT_CLOCK_SKEW_SECONDS + 2) * 1000;
    expect(intentCache.consumeDetailed("pub:after-ttl", nowSec() + 60, nowSec()).allowed).toBe(
      true,
    );

    // 3. ZkpVerifyAccessGate never evicts unexpired consumed challenges under flood
    let zkpNowMs = 1_750_000_000_000;
    const zkpGate = new ZkpVerifyAccessGate({
      nowFn: () => zkpNowMs,
      maxActiveChallenges: 10,
      maxConsumedChallenges: 2,
    });
    const holder = makeTestnetFixtureAddress(19);
    const p1 = zkpGate.issueChallenge({ minAge: 18, ttlMs: 120_000 });
    const p2 = zkpGate.issueChallenge({ minAge: 18, ttlMs: 120_000 });
    const p3 = zkpGate.issueChallenge({ minAge: 18, ttlMs: 120_000 });

    const pres1 = zkpGate.buildDeterministicFixturePresentation({
      policy: p1,
      holderAccount: holder,
      provesMinAge: 22,
    });
    const pres2 = zkpGate.buildDeterministicFixturePresentation({
      policy: p2,
      holderAccount: holder,
      provesMinAge: 22,
    });
    const pres3 = zkpGate.buildDeterministicFixturePresentation({
      policy: p3,
      holderAccount: holder,
      provesMinAge: 22,
    });

    expect(zkpGate.verifyPresentation(pres1).valid).toBe(true);
    expect(zkpGate.verifyPresentation(pres2).valid).toBe(true);

    // 3rd distinct challenge hits consumed-store capacity and fails closed without evicting p1
    const capBlocked = zkpGate.verifyPresentation(pres3);
    expect(capBlocked.valid).toBe(false);
    expect(capBlocked.errorCode).toBe("ERR_REPLAY");

    // Replaying p1 is STILL rejected as CHALLENGE_REPLAYED (never evicted!)
    const replayP1 = zkpGate.verifyPresentation(pres1);
    expect(replayP1.valid).toBe(false);
    expect(replayP1.reasonCode).toBe("CHALLENGE_REPLAYED");
    expect(replayP1.errorCode).toBe("ERR_REPLAY");

    // Once p1 & p2 expire, consumed store prunes and accepts a fresh challenge
    zkpNowMs += 120_001;
    const p4 = zkpGate.issueChallenge({ minAge: 18, ttlMs: 120_000 });
    const pres4 = zkpGate.buildDeterministicFixturePresentation({
      policy: p4,
      holderAccount: holder,
      provesMinAge: 22,
    });
    expect(zkpGate.verifyPresentation(pres4).valid).toBe(true);
  });

  it("preserves payment replay, intent-nonce replay, and Article 12 hash chain across simulated process restarts", async () => {
    const stateDir = makeTempStateDir("aegis402-restart-");
    const harness = await createMatchedTrustedAgentScenario("evm");
    const payerAcct = createInMemoryEd25519ConcordiumAccount(22, 500_000_000n, 1n);

    // Process 1: settle a valid sponsored call
    const { signer: signer1 } = createOfflineFacilitatorSigner({
      sponsorAccount: harness.sponsorAcct,
      knownAccounts: [payerAcct],
    });
    const engine1 = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      offlineFacilitatorSigner: signer1,
      stateDir,
    });

    const zkp1 = engine1.zkpGate.buildDeterministicFixturePresentation({
      policy: engine1.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 25,
    });
    const payment1 = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine1.priceAtomic,
      network: engine1.networkCaip2,
    });
    const intent1 = await harness.signIntentFor(engine1, {
      challengeId: zkp1.challengeId,
      intentSummary: "Pre-restart settled call",
    });

    const res1 = await engine1.evaluateProtectedRequest({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      intentProof: harness.intentProof,
      intentSummary: "Pre-restart settled call",
      requestIntent: intent1,
      zkpPresentation: zkp1,
      paymentPayload: payment1,
      customRecord: harness.validRecord,
      customCardRawText: harness.cardRawText,
    });
    expect(res1.ok).toBe(true);
    expect(res1.auditRecord.seq).toBe(1);
    expect(res1.auditRecord.prevHash).toBe(ARTICLE12_GENESIS_HASH);
    const headHashAfterProc1 = res1.auditRecord.recordSha256Hex;

    // Simulate full process restart: brand-new engine instance pointing at the same stateDir
    const payerAfterRestart = createInMemoryEd25519ConcordiumAccount(22, 500_000_000n, 1n);
    const { signer: signer2 } = createOfflineFacilitatorSigner({
      sponsorAccount: harness.sponsorAcct,
      knownAccounts: [payerAfterRestart],
    });
    const engine2 = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      offlineFacilitatorSigner: signer2,
      stateDir,
    });

    // Attempt A: Replay the exact settled payment payload with a fresh ZKP + fresh intent nonce
    const zkp2 = engine2.zkpGate.buildDeterministicFixturePresentation({
      policy: engine2.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 25,
    });
    const paymentReplayAfterRestart = await engine2.evaluateProtectedRequest({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      intentProof: harness.intentProof,
      intentSummary: "Post-restart payment replay",
      requestIntent: await harness.signIntentFor(engine2, {
        challengeId: zkp2.challengeId,
        intentSummary: "Post-restart payment replay",
      }),
      zkpPresentation: zkp2,
      paymentPayload: payment1,
      customRecord: harness.validRecord,
      customCardRawText: harness.cardRawText,
    });
    expect(paymentReplayAfterRestart.ok).toBe(false);
    expect(paymentReplayAfterRestart.httpStatus).toBe(409);
    expect(paymentReplayAfterRestart.errorCode).toBe("ERR_REPLAY");
    expect(paymentReplayAfterRestart.auditRecord.seq).toBe(2);
    expect(paymentReplayAfterRestart.auditRecord.prevHash).toBe(headHashAfterProc1);

    // Attempt B: Reuse the consumed AEGIS402_INTENT nonce with a brand-new nonce=2 payment
    const zkp3 = engine2.zkpGate.buildDeterministicFixturePresentation({
      policy: engine2.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 25,
    });
    const payment2 = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAfterRestart.accountAddress,
      senderPrivateKeyHex: payerAfterRestart.privateKeyHex,
      senderNonce: 2n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine2.priceAtomic,
      network: engine2.networkCaip2,
    });
    const reusedIntent = await harness.signIntentFor(engine2, {
      challengeId: zkp3.challengeId,
      intentSummary: "Post-restart intent nonce replay",
      mutate: (f) => ({ ...f, nonce: intent1.fields.nonce }),
    });
    const intentReplayAfterRestart = await engine2.evaluateProtectedRequest({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      intentProof: harness.intentProof,
      intentSummary: "Post-restart intent nonce replay",
      requestIntent: reusedIntent,
      zkpPresentation: zkp3,
      paymentPayload: payment2,
      customRecord: harness.validRecord,
      customCardRawText: harness.cardRawText,
    });
    expect(intentReplayAfterRestart.ok).toBe(false);
    expect(intentReplayAfterRestart.httpStatus).toBe(409);
    expect(intentReplayAfterRestart.reasonCode).toBe("INTENT_REPLAY");
    expect(intentReplayAfterRestart.auditRecord.seq).toBe(3);

    // Verify reloaded + continued Article 12 chain across process boundary
    const chainCheck = engine2.auditLedger.verifyChain();
    expect(chainCheck.valid).toBe(true);
    expect(chainCheck.checkedCount).toBe(3);
    expect(chainCheck.firstSeq).toBe(1);
    expect(chainCheck.lastSeq).toBe(3);
  });

  it("reconciles expiry windows to 120s across payment, intent, and ZKP challenge with 900s replay retention", async () => {
    expect(SERVER_MAX_TIMEOUT_SECONDS).toBe(120);
    expect(REQUEST_INTENT_MAX_LIFETIME_SECONDS).toBe(120);
    expect(DEFAULT_ZKP_CHALLENGE_TTL_MS).toBe(120_000);
    expect(DEFAULT_REPLAY_CACHE_TTL_MS).toBe(900_000);

    const harness = await createMatchedTrustedAgentScenario("evm");
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
      nowFn: () => nowMs,
    });

    // ZKP challenge default TTL is exactly 120s
    const zkpPolicy = engine.zkpGate.issueChallenge({ minAge: 18 });
    expect(Date.parse(zkpPolicy.expiresAtUtc) - Date.parse(zkpPolicy.issuedAtUtc)).toBe(120_000);

    // Intent lifetime of 121s (> 120s reconciled max) is rejected
    const zkpPres1 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: zkpPolicy,
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const validPay = await buildSponsoredCcdPaymentPayload({
      senderAddress: harness.payerAcct.accountAddress,
      senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
      expiryEpochSeconds: nowSec + 120,
    });
    const overLongIntent = await harness.signIntentFor(engine, {
      challengeId: zkpPres1.challengeId,
      intentSummary: "Intent exceeding reconciled 120s max",
      nowEpochSeconds: nowSec,
      lifetimeSeconds: 121,
    });
    const resIntent = await engine.evaluateProtectedRequest({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      intentProof: harness.intentProof,
      intentSummary: "Intent exceeding reconciled 120s max",
      requestIntent: overLongIntent,
      zkpPresentation: zkpPres1,
      paymentPayload: validPay,
      customRecord: harness.validRecord,
      customCardRawText: harness.cardRawText,
    });
    expect(resIntent.ok).toBe(false);
    expect(resIntent.reasonCode).toBe("INTENT_WINDOW_TOO_LONG");

    // Payment expiry of now + 125s (> 120s server window) is rejected
    const zkpPres2 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const overLongPay = await buildSponsoredCcdPaymentPayload({
      senderAddress: harness.payerAcct.accountAddress,
      senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
      expiryEpochSeconds: nowSec + 125,
    });
    const resPay = await engine.evaluateProtectedRequest({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      intentProof: harness.intentProof,
      intentSummary: "Payment exceeding reconciled 120s window",
      requestIntent: await harness.signIntentFor(engine, {
        challengeId: zkpPres2.challengeId,
        intentSummary: "Payment exceeding reconciled 120s window",
        nowEpochSeconds: nowSec,
        lifetimeSeconds: 120,
      }),
      zkpPresentation: zkpPres2,
      paymentPayload: overLongPay,
      customRecord: harness.validRecord,
      customCardRawText: harness.cardRawText,
    });
    expect(resPay.ok).toBe(false);
    expect(resPay.reasonCode).toBe("expiry_too_far_in_future");
    expect(resPay.errorCode).toBe("ERR_EXPIRED");
  });

  it("rolls back spend-cap and velocity reservations atomically when on-chain settlement fails", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const payerAcct = createInMemoryEd25519ConcordiumAccount(22, 500_000_000n, 1n);
    const { signer: baseSigner } = createOfflineFacilitatorSigner({
      sponsorAccount: harness.sponsorAcct,
      knownAccounts: [payerAcct],
    });

    // Fail the very first submission (e.g. RPC timeout / sponsor out of gas), succeed on retry
    let submitCalls = 0;
    const flakySigner = {
      ...baseSigner,
      submitTransaction: async (signedTxJSON: Parameters<typeof baseSigner.submitTransaction>[0]) => {
        submitCalls += 1;
        if (submitCalls === 1) {
          throw new Error("simulated_rpc_timeout");
        }
        return baseSigner.submitTransaction(signedTxJSON);
      },
    };

    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      priceAtomic: "100000",
      offlineFacilitatorSigner: flakySigner,
      circuitBreakerOptions: {
        maxRequestsPerWindow: 1, // Exactly 1 call allowed per minute
        windowMs: 60_000,
        dailySpendCapAtomic: 100_000n, // Exactly 1 call's worth of daily budget
        maxSinglePaymentAtomic: 100_000n,
      },
    });

    const payment = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: "100000",
      network: engine.networkCaip2,
    });

    // Attempt 1 fails during settlement -> budget.release() & replayCache.abort() must run!
    const zkp1 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 25,
    });
    const failed = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Transient RPC failure call",
        zkpPresentation: zkp1,
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(failed.ok).toBe(false);
    expect(failed.httpStatus).toBe(402);
    expect(engine.replayCache.inFlightCount).toBe(0);
    expect(engine.replayCache.size).toBe(0);

    // Attempt 2 retries with the same unspent payment -> MUST succeed because Attempt 1 rolled back!
    const zkp2 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 25,
    });
    const recovered = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Retry after rollback",
        zkpPresentation: zkp2,
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(recovered.ok).toBe(true);
    expect(recovered.httpStatus).toBe(200);
  });

  it("rejects pipe delimiters and control characters in AEGIS402_INTENT v1 fields (anti-field-smuggling)", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });
    const baseFields = await engine.buildRequestIntentFields({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      challengeId: "zkp_clean_id",
      ownerAccount: harness.ownerAcct,
      payerAccount: harness.payerAcct.accountAddress,
      intentSummary: "Clean summary",
    });

    for (const [label, badFields] of [
      ["pipe in resourcePath", { ...baseFields, resourcePath: "/api|injected" }],
      ["pipe in challengeId", { ...baseFields, challengeId: "zkp|smuggled" }],
      ["newline in tokenAddress", { ...baseFields, tokenAddress: "badge\nfake" }],
      ["pipe in asset", { ...baseFields, asset: "CCD|1" }],
      ["null byte in network", { ...baseFields, network: `${baseFields.network}\0` }],
    ] as const) {
      expect(() => buildRequestIntentMessage(badFields), label).toThrow(/without separators/i);
      const check = await verifyRequestIntent(
        {
          fields: badFields,
          scheme: "ethereum-personal-sign",
          signature_hex: "00".repeat(65),
        },
        harness.intentProof,
        {
          network: engine.networkCaip2,
          resourcePath: badFields.resourcePath,
          tokenAddress: badFields.tokenAddress,
          challengeId: badFields.challengeId,
          ownerAccount: harness.ownerAcct,
          payerAccount: harness.payerAcct.accountAddress,
          payToAccount: harness.payToAcct,
          asset: badFields.asset,
          amountAtomic: engine.priceAtomic,
          intentSummary: "Clean summary",
        },
      );
      expect(check.valid, label).toBe(false);
      expect(check.reasonCode, label).toBe("INTENT_MALFORMED");
      expect(check.httpStatus, label).toBe(400);
    }
  });

  it("builds and verifies a tamper-evident SHA-256 hash chain for EU AI Act Article 12 records", () => {
    const ledger = new Article12AuditLedger();
    const mk = (decision: "ALLOW" | "DENY", reasonCode: string, summary: string) =>
      ledger.append(
        buildArticle12AuditRecord({
          decision,
          reasonCode,
          network: "testnet",
          resourcePath: "/api/protected/alpha-signal",
          chain: "evm",
          agentAddress: "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
          intentSummary: summary,
          tokenAddress: "JyP9AEGIS402DemoBadge1",
          badgeValid: decision === "ALLOW",
          challengeId: "zkp_chain_test",
          minAgeRequired: 18,
          zkpValid: decision === "ALLOW",
          zkpReasonCode: decision === "ALLOW" ? "VERIFIED" : "MIN_AGE_NOT_MET",
          x402Settlement: null,
        }),
      );

    const r1 = mk("ALLOW", "VERIFIED_TRUSTED_SETTLEMENT", "Call #1");
    const r2 = mk("DENY", "MIN_AGE_NOT_MET", "Call #2");
    const r3 = mk("ALLOW", "VERIFIED_TRUSTED_SETTLEMENT", "Call #3");

    expect(r1.seq).toBe(1);
    expect(r1.prevHash).toBe(ARTICLE12_GENESIS_HASH);
    expect(r2.seq).toBe(2);
    expect(r2.prevHash).toBe(r1.recordSha256Hex);
    expect(r3.seq).toBe(3);
    expect(r3.prevHash).toBe(r2.recordSha256Hex);
    expect(verifyArticle12RecordIntegrity(r1)).toBe(true);
    expect(verifyArticle12RecordIntegrity(r2)).toBe(true);
    expect(verifyArticle12RecordIntegrity(r3)).toBe(true);

    // Intact chain passes
    const validCheck = ledger.verifyChain();
    expect(validCheck.valid).toBe(true);
    expect(validCheck.checkedCount).toBe(3);
    expect(validCheck.headHash).toBe(r3.recordSha256Hex);

    // Exported bundle includes verified chain + normative EU AI Act Art. 12 mapping
    const bundle = ledger.exportBundleJson();
    expect(bundle.chainIntegrity.valid).toBe(true);
    expect(bundle.headHash).toBe(r3.recordSha256Hex);
    expect(bundle.article12FieldMapping).toEqual(ARTICLE12_FIELD_MAPPING);
    expect(verifyArticle12Chain(bundle.records).valid).toBe(true);

    // Tamper 1: Payload field modified on record #2
    const edited = [
      r1,
      {
        ...r2,
        actionIntent: { ...r2.actionIntent, intentSummary: "Tampered summary" },
      },
      r3,
    ];
    const editRes = verifyArticle12Chain(edited);
    expect(editRes.valid).toBe(false);
    expect(editRes.brokenAtSeq).toBe(2);

    // Tamper 2: Record deleted (gap seq 1 -> seq 3)
    const deleted = [r1, r3];
    const delRes = verifyArticle12Chain(deleted);
    expect(delRes.valid).toBe(false);
    expect(delRes.brokenAtIndex).toBe(1);

    // Tamper 3: Records reordered
    const reordered = [r1, r3, r2];
    const reorderRes = verifyArticle12Chain(reordered);
    expect(reorderRes.valid).toBe(false);

    // Tamper 4: Corrupted genesis prevHash
    const badGenesis = [{ ...r1, prevHash: "f".repeat(64) }, r2, r3];
    const genesisRes = verifyArticle12Chain(badGenesis);
    expect(genesisRes.valid).toBe(false);
    expect(genesisRes.brokenAtSeq).toBe(1);
  });
});
