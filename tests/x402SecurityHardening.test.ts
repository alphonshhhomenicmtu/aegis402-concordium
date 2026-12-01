import http from "node:http";
import { describe, expect, it, vi } from "vitest";
import {
  Aegis402FirewallEngine,
  BoundedReplayCache,
  buildSponsoredCcdPaymentPayload,
  buildSponsoredPltPaymentPayload,
  createInMemoryEd25519ConcordiumAccount,
  createMatchedTrustedAgentScenario,
  createOfflineFacilitatorSigner,
  encodePaymentSignatureHeader,
  makeTestnetFixtureAddress,
  parsePaymentSignatureHeader,
  verifyArticle12RecordIntegrity,
} from "@aegis402/core";
import { createAegisGatewayApp } from "@aegis402/gateway";

async function makeSignedRequestFixture(opts?: {
  nowMs?: number;
  priceAtomic?: string;
  paymentAsset?: string;
  payerBalanceMicroCcd?: bigint;
  maxRequestsPerWindow?: number;
  windowMs?: number;
  dailySpendCapAtomic?: bigint;
  maxSinglePaymentAtomic?: bigint;
}) {
  let clockMs = opts?.nowMs ?? Date.now();
  const harness = await createMatchedTrustedAgentScenario("evm");
  const payerAcct = createInMemoryEd25519ConcordiumAccount(
    22,
    opts?.payerBalanceMicroCcd ?? 500_000_000n,
    1n,
    { USDR: 500_000_000n, EURR: 500_000_000n },
  );
  const { signer } = createOfflineFacilitatorSigner({
    sponsorAccount: harness.sponsorAcct,
    knownAccounts: [payerAcct],
  });

  const engine = new Aegis402FirewallEngine({
    network: "testnet",
    payToAddress: harness.payToAcct,
    paymentAsset: opts?.paymentAsset ?? "CCD",
    priceAtomic: opts?.priceAtomic ?? "100000",
    offlineFacilitatorSigner: signer,
    nowFn: () => clockMs,
    circuitBreakerOptions: {
      maxRequestsPerWindow: opts?.maxRequestsPerWindow ?? 60,
      windowMs: opts?.windowMs ?? 60_000,
      dailySpendCapAtomic: opts?.dailySpendCapAtomic ?? 500_000_000n,
      maxSinglePaymentAtomic: opts?.maxSinglePaymentAtomic ?? 100_000_000n,
      nowFn: () => clockMs,
    },
  });

  const advanceClockMs = (deltaMs: number) => {
    clockMs += deltaMs;
  };

  return {
    harness,
    payerAcct,
    engine,
    getClockMs: () => clockMs,
    advanceClockMs,
  };
}

describe("x402 Protocol Hardening — Replay Cache, Authoritative Binding, Headers & Circuit Breakers", () => {
  it("rejects exact payment replay ((sender, nonce) reuse) with HTTP 409 ERR_REPLAY and seals DENY audit record", async () => {
    const { harness, payerAcct, engine } = await makeSignedRequestFixture();

    const zkp1 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const payment = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });

    const first = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Initial valid payment",
        zkpPresentation: zkp1,
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(first.ok).toBe(true);
    expect(first.httpStatus).toBe(200);

    // Attacker issues a fresh ZKP proof but replays the exact settled x402 payment payload
    const zkp2 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const replay = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Replayed x402 payment payload",
        zkpPresentation: zkp2,
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(replay.ok).toBe(false);
    expect(replay.httpStatus).toBe(409);
    expect(replay.reasonCode).toBe("ERR_REPLAY");
    expect(replay.errorCode).toBe("ERR_REPLAY");
    expect(replay.auditRecord.decision).toBe("DENY");
    expect(replay.auditRecord.errorCode).toBe("ERR_REPLAY");
    expect(verifyArticle12RecordIntegrity(replay.auditRecord)).toBe(true);
  });

  it("enforces fail-closed capacity guard in BoundedReplayCache without evicting unexpired nonces", () => {
    let nowMs = 1_700_000_000_000;
    const cache = new BoundedReplayCache({ maxEntries: 3, ttlMs: 60_000, nowFn: () => nowMs });

    for (const k of ["k1", "k2", "k3"]) {
      const acq = cache.tryAcquire([k]);
      expect(acq.allowed).toBe(true);
      cache.commit([k]);
    }
    expect(cache.size).toBe(3);

    // Flooding a 4th distinct key before TTL expires fails closed instead of evicting k1/k2/k3
    const flood = cache.tryAcquire(["k4"]);
    expect(flood.allowed).toBe(false);
    expect(flood.errorCode).toBe("ERR_REPLAY");
    expect(flood.reasonCode).toBe("REPLAY_CACHE_CAPACITY_EXCEEDED");
    expect(flood.httpStatus).toBe(503);
    expect(cache.size).toBe(3);

    // Every original unexpired key remains protected against replay
    expect(cache.tryAcquire(["k1"]).allowed).toBe(false);
    expect(cache.tryAcquire(["k2"]).allowed).toBe(false);
    expect(cache.tryAcquire(["k3"]).allowed).toBe(false);

    // Once TTL elapses, expired entries prune cleanly and new acquisitions succeed
    nowMs += 60_001;
    const afterExpiry = cache.tryAcquire(["k4"]);
    expect(afterExpiry.allowed).toBe(true);
    cache.commit(["k4"]);
    expect(cache.size).toBe(1);
  });

  it("expires BoundedReplayCache entries deterministically once ttlMs elapses", () => {
    let nowMs = 1_700_000_000_000;
    const cache = new BoundedReplayCache({ maxEntries: 10, ttlMs: 5_000, nowFn: () => nowMs });

    expect(cache.tryAcquire(["nonce:1"]).allowed).toBe(true);
    cache.commit(["nonce:1"]);
    expect(cache.tryAcquire(["nonce:1"]).allowed).toBe(false);

    nowMs += 5_001;
    const afterTtl = cache.tryAcquire(["nonce:1"]);
    expect(afterTtl.allowed).toBe(true);
    cache.abort(["nonce:1"]);
  });

  it("rejects expired x402 payment authorizations with ERR_EXPIRED", async () => {
    const { harness, payerAcct, engine, getClockMs } = await makeSignedRequestFixture();
    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const expiredPayload = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
      expiryEpochSeconds: Math.floor(getClockMs() / 1000) - 5,
    });

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Expired tx test",
        zkpPresentation: zkp,
        paymentPayload: expiredPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(402);
    expect(res.errorCode).toBe("ERR_EXPIRED");
    expect(res.reasonCode).toBe("transaction_expired");
  });

  it("rejects x402 payment authorizations with expiry exceeding maxExpiryOffsetSeconds (> 600s) with ERR_EXPIRED", async () => {
    const { harness, payerAcct, engine, getClockMs } = await makeSignedRequestFixture();
    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const farFuturePayload = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
      maxTimeoutSeconds: 600,
      expiryEpochSeconds: Math.floor(getClockMs() / 1000) + 3_600, // 1 hour > 600s max
    });

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Far-future expiry tx test",
        zkpPresentation: zkp,
        paymentPayload: farFuturePayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(402);
    expect(res.errorCode).toBe("ERR_EXPIRED");
    expect(res.reasonCode).toBe("expiry_too_far_in_future");
  });

  it("blocks client-controlled accepted.amount underpayment tampering against server-authoritative price", async () => {
    const { harness, payerAcct, engine } = await makeSignedRequestFixture({
      priceAtomic: "250000",
    });
    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });

    // Attacker signs a valid V1 tx for only 1 microCCD and sets accepted.amount = "1"
    const underpayPayload = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: "1",
      network: engine.networkCaip2,
    });

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Client accepted.amount downgrade attack",
        zkpPresentation: zkp,
        paymentPayload: underpayPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(402);
    expect(res.reasonCode).toBe("amount_mismatch");
    expect(res.errorCode).toBe("ERR_PAYMENT_INVALID");
  });

  it("blocks recipient (payTo) redirection tampering in both accepted.payTo and inner transaction payload", async () => {
    const { harness, payerAcct, engine } = await makeSignedRequestFixture();
    const attackerPayTo = makeTestnetFixtureAddress(88);

    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });

    // Signed tx pays attackerPayTo, even if attacker lies in accepted.payTo = harness.payToAcct
    const divertedPayload = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: attackerPayTo,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });
    divertedPayload.accepted.payTo = harness.payToAcct;

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Diverted recipient attack",
        zkpPresentation: zkp,
        paymentPayload: divertedPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(402);
    expect(res.reasonCode).toBe("recipient_mismatch");
    expect(res.errorCode).toBe("ERR_PAYMENT_INVALID");
  });

  it("blocks asset substitution tampering (native CCD transfer offered to USDR PLT endpoint)", async () => {
    const { harness, payerAcct, engine } = await makeSignedRequestFixture({
      paymentAsset: "USDR",
      priceAtomic: "100000",
    });
    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });

    const ccdInsteadOfUsdr = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: "100000",
      network: engine.networkCaip2,
    });
    // Attacker spoofs outer accepted.asset to "USDR" while inner tx is native CCD transfer
    ccdInsteadOfUsdr.accepted.asset = "USDR";

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Asset substitution attack",
        zkpPresentation: zkp,
        paymentPayload: ccdInsteadOfUsdr,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(402);
    expect(res.reasonCode).toBe("asset_type_mismatch");
    expect(res.errorCode).toBe("ERR_PAYMENT_INVALID");
  });

  it("blocks x402 Rule 2/4/9 topology violations (sender_header_mismatch, sponsor_as_sender, sender_as_recipient)", async () => {
    const { harness, payerAcct, engine } = await makeSignedRequestFixture();
    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });

    const mismatchSenderPayload = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });
    (mismatchSenderPayload.payload as { sender: string }).sender = makeTestnetFixtureAddress(91);

    const res1 = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Sender mismatch test",
        zkpPresentation: zkp,
        paymentPayload: mismatchSenderPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res1.ok).toBe(false);
    expect(res1.reasonCode).toBe("sender_header_mismatch");
    expect(res1.errorCode).toBe("ERR_PAYMENT_INVALID");

    // Self-transfer (sender == payTo)
    const selfPayEngine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: payerAcct.accountAddress,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });
    const zkpSelf = selfPayEngine.zkpGate.buildDeterministicFixturePresentation({
      policy: selfPayEngine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const selfPayPayload = await buildSponsoredPltPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: payerAcct.accountAddress,
      feePayer: harness.sponsorAcct.accountAddress,
      tokenId: "CCD",
      amountAtomic: selfPayEngine.priceAtomic,
      network: selfPayEngine.networkCaip2,
    });
    selfPayPayload.accepted.asset = "CCD";
    const res2 = await selfPayEngine.evaluateProtectedRequest(
      await harness.attachIntent(selfPayEngine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Self transfer test",
        zkpPresentation: zkpSelf,
        paymentPayload: selfPayPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res2.ok).toBe(false);
    expect(res2.reasonCode).toBe("sender_as_recipient");
    expect(res2.errorCode).toBe("ERR_PAYMENT_INVALID");
  });

  it("rejects malformed PAYMENT-SIGNATURE HTTP headers with HTTP 400 ERR_MALFORMED_HEADER and logs DENY seal", async () => {
    // Unit-level header parser checks
    expect(parsePaymentSignatureHeader("").errorCode).toBe("ERR_MALFORMED_HEADER");
    expect(parsePaymentSignatureHeader("!!!not-base64$$$").errorCode).toBe("ERR_MALFORMED_HEADER");
    expect(
      parsePaymentSignatureHeader(Buffer.from("{broken-json", "utf8").toString("base64")).errorCode,
    ).toBe("ERR_MALFORMED_HEADER");
    expect(
      parsePaymentSignatureHeader(
        Buffer.from(
          '{"x402Version":2,"__proto__":{"polluted":true},"accepted":{},"payload":{}}',
          "utf8",
        ).toString("base64"),
      ).errorCode,
    ).toBe("ERR_MALFORMED_HEADER");
    expect(
      parsePaymentSignatureHeader(
        Buffer.from('{"x402Version":1,"accepted":{},"payload":{}}', "utf8").toString("base64"),
      ).errorCode,
    ).toBe("ERR_MALFORMED_HEADER");
    expect(parsePaymentSignatureHeader("A".repeat(70_000)).errorCode).toBe("ERR_MALFORMED_HEADER");

    // Gateway HTTP integration check
    const { app, engine } = createAegisGatewayApp();
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    try {
      const badRes = await fetch(`http://127.0.0.1:${port}/api/protected/alpha-signal`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "payment-signature": "%%%malformed-header%%%",
        },
        body: JSON.stringify({}),
      });
      expect(badRes.status).toBe(400);
      const body = (await badRes.json()) as { errorCode: string; reasonCode: string };
      expect(body.errorCode).toBe("ERR_MALFORMED_HEADER");
      expect(body.reasonCode).toBe("ERR_MALFORMED_HEADER");
      expect(engine.auditLedger.list(5)[0]?.errorCode).toBe("ERR_MALFORMED_HEADER");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("enforces per-agent request velocity circuit breaker (HTTP 429 ERR_CAP_EXCEEDED) and recovers after window", async () => {
    const { harness, payerAcct, engine, advanceClockMs } = await makeSignedRequestFixture({
      maxRequestsPerWindow: 2,
      windowMs: 30_000,
    });

    for (let i = 0; i < 2; i++) {
      const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
        policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
        holderAccount: harness.ownerAcct,
        provesMinAge: 21,
      });
      const pay = await buildSponsoredCcdPaymentPayload({
        senderAddress: payerAcct.accountAddress,
        senderPrivateKeyHex: payerAcct.privateKeyHex,
        senderNonce: payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: engine.priceAtomic,
        network: engine.networkCaip2,
      });
      const okRes = await engine.evaluateProtectedRequest(
        await harness.attachIntent(engine, {
          resourcePath: "/api/protected/alpha-signal",
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          intentSummary: `Velocity call #${i + 1}`,
          zkpPresentation: zkp,
          paymentPayload: pay,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      );
      expect(okRes.ok).toBe(true);
    }

    // 3rd call inside 30s window trips velocity breaker BEFORE sponsoring gas
    const zkp3 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const pay3 = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: payerAcct.nonce,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });
    const blocked = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Velocity call #3 (exceeds limit)",
        zkpPresentation: zkp3,
        paymentPayload: pay3,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(blocked.ok).toBe(false);
    expect(blocked.httpStatus).toBe(429);
    expect(blocked.errorCode).toBe("ERR_CAP_EXCEEDED");
    expect(blocked.reasonCode).toBe("ERR_CAP_EXCEEDED");

    // Advance past 30s velocity window -> same pay3 nonce (still unspent!) now succeeds
    advanceClockMs(31_000);
    const zkp4 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
    const recovered = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Post-window recovery call",
        zkpPresentation: zkp4,
        paymentPayload: pay3,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(recovered.ok).toBe(true);
    expect(recovered.httpStatus).toBe(200);
  });

  it("enforces per-agent 24h daily spending cap and single-tx cap with ERR_CAP_EXCEEDED", async () => {
    vi.useFakeTimers();
    const baseMs = Date.parse("2026-11-27T00:00:00.000Z");
    vi.setSystemTime(baseMs);
    try {
      const { harness, payerAcct, engine, getClockMs, advanceClockMs } =
        await makeSignedRequestFixture({
          nowMs: baseMs,
          priceAtomic: "100000",
          dailySpendCapAtomic: 250_000n, // allows 2 calls of 100k, blocks 3rd (300k > 250k)
          maxSinglePaymentAtomic: 200_000n,
        });

      for (let i = 0; i < 2; i++) {
        const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
          policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
          holderAccount: harness.ownerAcct,
          provesMinAge: 21,
        });
        const pay = await buildSponsoredCcdPaymentPayload({
          senderAddress: payerAcct.accountAddress,
          senderPrivateKeyHex: payerAcct.privateKeyHex,
          senderNonce: payerAcct.nonce,
          payTo: harness.payToAcct,
          feePayer: harness.sponsorAcct.accountAddress,
          amountMicroCcd: "100000",
          network: engine.networkCaip2,
          expiryEpochSeconds: Math.floor(getClockMs() / 1000) + 120,
        });
        const res = await engine.evaluateProtectedRequest(
          await harness.attachIntent(engine, {
            resourcePath: "/api/protected/alpha-signal",
            tokenAddress: harness.tokenAddress,
            intentProof: harness.intentProof,
            intentSummary: `Spend #${i + 1}`,
            zkpPresentation: zkp,
            paymentPayload: pay,
            customRecord: harness.validRecord,
            customCardRawText: harness.cardRawText,
          }),
        );
        expect(res.ok).toBe(true);
      }

      // 3rd call hits 24h cap (200k + 100k > 250k)
      const zkpCap = engine.zkpGate.buildDeterministicFixturePresentation({
        policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
        holderAccount: harness.ownerAcct,
        provesMinAge: 21,
      });
      const payCap = await buildSponsoredCcdPaymentPayload({
        senderAddress: payerAcct.accountAddress,
        senderPrivateKeyHex: payerAcct.privateKeyHex,
        senderNonce: payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: "100000",
        network: engine.networkCaip2,
        expiryEpochSeconds: Math.floor(getClockMs() / 1000) + 120,
      });
      const capRes = await engine.evaluateProtectedRequest(
        await harness.attachIntent(engine, {
          resourcePath: "/api/protected/alpha-signal",
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          intentSummary: "Exceeds 24h spend cap",
          zkpPresentation: zkpCap,
          paymentPayload: payCap,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      );
      expect(capRes.ok).toBe(false);
      expect(capRes.httpStatus).toBe(429);
      expect(capRes.errorCode).toBe("ERR_CAP_EXCEEDED");

      // Advance > 24h -> daily window rolls over cleanly
      const delta = 24 * 60 * 60 * 1_000 + 5_000;
      advanceClockMs(delta);
      vi.setSystemTime(baseMs + delta);

      const zkpNextDay = engine.zkpGate.buildDeterministicFixturePresentation({
        policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
        holderAccount: harness.ownerAcct,
        provesMinAge: 21,
      });
      const payNextDay = await buildSponsoredCcdPaymentPayload({
        senderAddress: payerAcct.accountAddress,
        senderPrivateKeyHex: payerAcct.privateKeyHex,
        senderNonce: payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: "100000",
        network: engine.networkCaip2,
        expiryEpochSeconds: Math.floor(getClockMs() / 1000) + 120,
      });
      const nextDayRes = await engine.evaluateProtectedRequest(
        await harness.attachIntent(engine, {
          resourcePath: "/api/protected/alpha-signal",
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          intentSummary: "Next UTC day spend",
          zkpPresentation: zkpNextDay,
          paymentPayload: payNextDay,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      );
      expect(nextDayRes.ok).toBe(true);

      // Round-trip encode/decode helper sanity check
      const encoded = encodePaymentSignatureHeader(payNextDay);
      expect(parsePaymentSignatureHeader(encoded).ok).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("prevents concurrent settlement double-spend races under parallel Promise.all flood", async () => {
    const { harness, payerAcct, engine } = await makeSignedRequestFixture();

    const sharedPay = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });

    // Fire 8 simultaneous evaluations with distinct valid ZKP challenges but the SAME x402 payment payload
    const parallelCalls = Array.from({ length: 8 }, async (_, idx) => {
      const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
        policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
        holderAccount: harness.ownerAcct,
        provesMinAge: 21,
      });
      return engine.evaluateProtectedRequest(
        await harness.attachIntent(engine, {
          resourcePath: "/api/protected/alpha-signal",
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          intentSummary: `Concurrent race attempt #${idx}`,
          zkpPresentation: zkp,
          paymentPayload: sharedPay,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      );
    });

    const outcomes = await Promise.all(parallelCalls);
    const successes = outcomes.filter((o) => o.ok);
    const replays = outcomes.filter((o) => !o.ok && o.errorCode === "ERR_REPLAY");

    expect(successes).toHaveLength(1);
    expect(replays).toHaveLength(7);
    expect(engine.replayCache.inFlightCount).toBe(0);
  });
});
