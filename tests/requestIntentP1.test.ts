import http from "node:http";
import { describe, expect, it } from "vitest";
import {
  Aegis402FirewallEngine,
  buildRequestIntentMessage,
  buildSponsoredCcdPaymentPayload,
  canonicalConcordiumAccount,
  createEvmAgentIdentity,
  createInMemoryEd25519ConcordiumAccount,
  createMatchedTrustedAgentScenario,
  createOfflineFacilitatorSigner,
  makeTestnetFixtureAddress,
  REQUEST_INTENT_MAX_LIFETIME_SECONDS,
  sha256Utf8Hex,
  signRequestIntentWithEvmKey,
  verifyArticle12RecordIntegrity,
  verifyRequestIntentSignature,
  type InMemoryConcordiumKeyAccount,
  type ProtectedGatewayRequest,
  type RequestIntentFields,
} from "@aegis402/core";
import { createAegisGatewayApp } from "@aegis402/gateway";

const RESOURCE = "/api/protected/alpha-signal";

async function setup(opts?: {
  chain?: "evm" | "solana";
  maxRequestsPerWindow?: number;
  extraPayers?: InMemoryConcordiumKeyAccount[];
}) {
  let clockMs = Date.now();
  const harness = await createMatchedTrustedAgentScenario(opts?.chain ?? "evm");
  // The facilitator knows every payer, so an attacker's own payment would really settle
  // if the intent gate let it through.
  const { signer } = createOfflineFacilitatorSigner({
    sponsorAccount: harness.sponsorAcct,
    knownAccounts: [harness.payerAcct, ...(opts?.extraPayers ?? [])],
  });
  const engine = new Aegis402FirewallEngine({
    network: "testnet",
    payToAddress: harness.payToAcct,
    priceAtomic: "100000",
    offlineFacilitatorSigner: signer,
    nowFn: () => clockMs,
    circuitBreakerOptions: {
      maxRequestsPerWindow: opts?.maxRequestsPerWindow ?? 60,
      windowMs: 60_000,
      dailySpendCapAtomic: 500_000_000n,
      maxSinglePaymentAtomic: 100_000_000n,
      nowFn: () => clockMs,
    },
  });

  const freshZkp = () =>
    engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });

  const payFrom = (acct: InMemoryConcordiumKeyAccount) =>
    buildSponsoredCcdPaymentPayload({
      senderAddress: acct.accountAddress,
      senderPrivateKeyHex: acct.privateKeyHex,
      senderNonce: acct.nonce,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
      expiryEpochSeconds: Math.floor(clockMs / 1000) + 100,
    });

  const baseReq = (
    zkp: ReturnType<typeof freshZkp>,
    payment: Awaited<ReturnType<typeof payFrom>>,
    intentSummary: string,
  ): ProtectedGatewayRequest => ({
    resourcePath: RESOURCE,
    tokenAddress: harness.tokenAddress,
    intentProof: harness.intentProof,
    intentSummary,
    zkpPresentation: zkp,
    paymentPayload: payment,
    customRecord: harness.validRecord,
    customCardRawText: harness.cardRawText,
  });

  return {
    harness,
    engine,
    freshZkp,
    payFrom,
    baseReq,
    nowSec: () => Math.floor(clockMs / 1000),
    advanceMs: (d: number) => {
      clockMs += d;
    },
  };
}

describe("P1 per-request intent signature (AEGIS402_INTENT v1)", () => {
  it("settles an honest EVM and Solana intent and seals the signed summary in the Art. 12 record", async () => {
    for (const chain of ["evm", "solana"] as const) {
      const t = await setup({ chain });
      const zkp = t.freshZkp();
      const summary = `Buy one alpha signal (${chain})`;
      const intent = await t.harness.signIntentFor(t.engine, {
        challengeId: zkp.challengeId,
        intentSummary: summary,
      });
      expect(buildRequestIntentMessage(intent.fields)).toMatch(/^AEGIS402_INTENT\|v1\|ccd:/);

      const res = await t.engine.evaluateProtectedRequest({
        ...t.baseReq(zkp, await t.payFrom(t.harness.payerAcct), summary),
        requestIntent: intent,
      });
      expect(res.ok).toBe(true);
      expect(res.httpStatus).toBe(200);

      const ai = res.auditRecord.actionIntent;
      expect(ai.requestIntent.status).toBe("VERIFIED");
      expect(ai.requestIntent.intentSummarySigned).toBe(true);
      expect(ai.requestIntent.nonce).toBe(intent.fields.nonce);
      expect(ai.intentSignatureHex).toBe(intent.signature_hex);
      expect(ai.cis8BindingSignatureHex).toBe(t.harness.intentProof.proof.signature_hex);
      expect(ai.intentSummarySha256Hex).toBe(sha256Utf8Hex(summary));
      expect(ai.intentSummarySha256Hex).toBe(intent.fields.intentSummarySha256Hex);
      expect(verifyArticle12RecordIntegrity(res.auditRecord)).toBe(true);
    }
  });

  it("rejects a request carrying only the static CIS-8 registration proof, before any lock or budget", async () => {
    const t = await setup();
    const payment = await t.payFrom(t.harness.payerAcct);
    const res = await t.engine.evaluateProtectedRequest(
      t.baseReq(t.freshZkp(), payment, "No per-request intent"),
    );
    expect(res.httpStatus).toBe(403);
    expect(res.reasonCode).toBe("INTENT_SIGNATURE_REQUIRED");
    expect(res.errorCode).toBe("ERR_IDENTITY_UNVERIFIED");
    expect(res.auditRecord.actionIntent.requestIntent.status).toBe("NOT_PRESENTED");
    expect(res.auditRecord.actionIntent.requestIntent.intentSummarySigned).toBe(false);
    expect(res.auditRecord.actionIntent.intentSignatureHex).toBeUndefined();
    expect(t.engine.replayCache.inFlightCount).toBe(0);

    // The same payment was never locked, so the honest signed retry still settles.
    const zkp = t.freshZkp();
    const ok = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp, payment, "Signed retry"),
      requestIntent: await t.harness.signIntentFor(t.engine, {
        challengeId: zkp.challengeId,
        intentSummary: "Signed retry",
      }),
    });
    expect(ok.ok).toBe(true);
  });

  it("rejects a replayed intent signature (stale challenge) and a reused nonce", async () => {
    const t = await setup();
    const zkp1 = t.freshZkp();
    const intent = await t.harness.signIntentFor(t.engine, {
      challengeId: zkp1.challengeId,
      intentSummary: "First call",
    });
    const first = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp1, await t.payFrom(t.harness.payerAcct), "First call"),
      requestIntent: intent,
    });
    expect(first.ok).toBe(true);

    // Replay the exact signed intent with a fresh ZKP challenge and a fresh payment.
    const replay = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(t.freshZkp(), await t.payFrom(t.harness.payerAcct), "First call"),
      requestIntent: intent,
    });
    expect(replay.ok).toBe(false);
    expect(replay.httpStatus).toBe(403);
    expect(replay.reasonCode).toBe("INTENT_CONTEXT_MISMATCH");
    expect(replay.auditRecord.actionIntent.requestIntent.status).toBe("REJECTED");
    expect(verifyArticle12RecordIntegrity(replay.auditRecord)).toBe(true);

    // A new valid signature that reuses the consumed nonce is still single-use.
    const zkp3 = t.freshZkp();
    const reusedNonce = await t.harness.signIntentFor(t.engine, {
      challengeId: zkp3.challengeId,
      intentSummary: "Reused nonce",
      mutate: (f) => ({ ...f, nonce: intent.fields.nonce }),
    });
    const nonceReplay = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp3, await t.payFrom(t.harness.payerAcct), "Reused nonce"),
      requestIntent: reusedNonce,
    });
    expect(nonceReplay.httpStatus).toBe(409);
    expect(nonceReplay.reasonCode).toBe("INTENT_REPLAY");
    expect(nonceReplay.errorCode).toBe("ERR_REPLAY");
    expect(t.engine.replayCache.inFlightCount).toBe(0);
  });

  it("rejects a tampered intentSummary that the agent never signed", async () => {
    const t = await setup();
    const zkp = t.freshZkp();
    const intent = await t.harness.signIntentFor(t.engine, {
      challengeId: zkp.challengeId,
      intentSummary: "Buy 1 signal for 0.10 CCD",
    });
    const res = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp, await t.payFrom(t.harness.payerAcct), "Approve unlimited spending"),
      requestIntent: intent,
    });
    expect(res.httpStatus).toBe(403);
    expect(res.reasonCode).toBe("INTENT_SUMMARY_MISMATCH");
    expect(res.errorCode).toBe("ERR_INTENT_INVALID");
    // The ledger shows the logged summary was not covered by the signature.
    expect(res.auditRecord.actionIntent.requestIntent.intentSummarySigned).toBe(false);
    expect(res.auditRecord.actionIntent.intentSummarySha256Hex).not.toBe(
      intent.fields.intentSummarySha256Hex,
    );
  });

  it("rejects expired, future-dated and over-long intent windows", async () => {
    const t = await setup();
    const cases: Array<{
      label: string;
      nowEpochSeconds?: number;
      lifetimeSeconds?: number;
      reason: string;
    }> = [
      {
        label: "expired",
        nowEpochSeconds: t.nowSec() - 400,
        lifetimeSeconds: 120,
        reason: "INTENT_EXPIRED",
      },
      {
        label: "future",
        nowEpochSeconds: t.nowSec() + 600,
        lifetimeSeconds: 120,
        reason: "INTENT_NOT_YET_VALID",
      },
      {
        label: "too-long",
        lifetimeSeconds: REQUEST_INTENT_MAX_LIFETIME_SECONDS + 1,
        reason: "INTENT_WINDOW_TOO_LONG",
      },
    ];
    for (const c of cases) {
      const zkp = t.freshZkp();
      const res = await t.engine.evaluateProtectedRequest({
        ...t.baseReq(zkp, await t.payFrom(t.harness.payerAcct), c.label),
        requestIntent: await t.harness.signIntentFor(t.engine, {
          challengeId: zkp.challengeId,
          intentSummary: c.label,
          nowEpochSeconds: c.nowEpochSeconds,
          lifetimeSeconds: c.lifetimeSeconds,
        }),
      });
      expect(res.ok, c.label).toBe(false);
      expect(res.reasonCode, c.label).toBe(c.reason);
    }

    // A valid intent that expires while queued is rejected at evaluation time.
    const zkp = t.freshZkp();
    const shortIntent = await t.harness.signIntentFor(t.engine, {
      challengeId: zkp.challengeId,
      intentSummary: "short",
      lifetimeSeconds: 5,
    });
    const payment = await t.payFrom(t.harness.payerAcct);
    t.advanceMs(6_000);
    const late = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp, payment, "short"),
      requestIntent: shortIntent,
    });
    expect(late.reasonCode).toBe("INTENT_EXPIRED");
    expect(late.errorCode).toBe("ERR_EXPIRED");
  });

  it("rejects an intent signed for a different recipient, amount, asset or payer", async () => {
    const t = await setup();
    const otherAccount = canonicalConcordiumAccount(makeTestnetFixtureAddress(77))!;
    const mutations: Array<[string, (f: RequestIntentFields) => RequestIntentFields]> = [
      ["recipient", (f) => ({ ...f, payToAccount: otherAccount })],
      ["amount", (f) => ({ ...f, amountAtomic: "1" })],
      ["asset", (f) => ({ ...f, asset: "USDR" })],
      ["payer", (f) => ({ ...f, payerAccount: otherAccount })],
    ];
    for (const [label, mutate] of mutations) {
      const zkp = t.freshZkp();
      const res = await t.engine.evaluateProtectedRequest({
        ...t.baseReq(zkp, await t.payFrom(t.harness.payerAcct), label),
        requestIntent: await t.harness.signIntentFor(t.engine, {
          challengeId: zkp.challengeId,
          intentSummary: label,
          mutate,
        }),
      });
      expect(res.httpStatus, label).toBe(403);
      expect(res.reasonCode, label).toBe("INTENT_PAYMENT_MISMATCH");
      expect(t.engine.replayCache.inFlightCount).toBe(0);
    }
  });

  it("rejects fields edited after signing, a rogue key, a wrong scheme and non-canonical accounts", async () => {
    const t = await setup();
    const zkp = t.freshZkp();
    const honest = await t.harness.signIntentFor(t.engine, {
      challengeId: zkp.challengeId,
      intentSummary: "edit",
    });
    const payment = await t.payFrom(t.harness.payerAcct);

    const edited = { ...honest, fields: { ...honest.fields, amountAtomic: "1" } };
    const r1 = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp, payment, "edit"),
      requestIntent: edited,
    });
    expect(r1.reasonCode).toBe("INTENT_SIGNATURE_INVALID");

    const zkp2 = t.freshZkp();
    const rogue = await signRequestIntentWithEvmKey({
      privateKeyHex: createEvmAgentIdentity().privateKeyHex,
      fields: { ...honest.fields, challengeId: zkp2.challengeId },
    });
    const r2 = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp2, payment, "edit"),
      requestIntent: rogue,
    });
    expect(r2.reasonCode).toBe("INTENT_SIGNATURE_INVALID");
    expect((await verifyRequestIntentSignature(honest, t.harness.intentProof)).valid).toBe(true);
    expect((await verifyRequestIntentSignature(rogue, t.harness.intentProof)).valid).toBe(false);

    const zkp3 = t.freshZkp();
    const wrongScheme = await t.harness.signIntentFor(t.engine, {
      challengeId: zkp3.challengeId,
      intentSummary: "edit",
    });
    const r3 = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp3, payment, "edit"),
      requestIntent: { ...wrongScheme, scheme: "solana-ed25519" },
    });
    expect(r3.reasonCode).toBe("INTENT_SIGNATURE_INVALID");

    const zkp4 = t.freshZkp();
    const nonCanonical = await t.harness
      .signIntent({
        ...honest.fields,
        challengeId: zkp4.challengeId,
        // A raw fixture address is not the alias-0 form, so it must be refused.
        payToAccount: t.harness.payToAcct,
      })
      .catch((e: Error) => e);
    expect(nonCanonical).toBeInstanceOf(Error);
    const r4 = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkp4, payment, "edit"),
      requestIntent: {
        ...honest,
        fields: {
          ...honest.fields,
          challengeId: zkp4.challengeId,
          payToAccount: t.harness.payToAcct,
        },
      },
    });
    expect(r4.httpStatus).toBe(400);
    expect(r4.reasonCode).toBe("INTENT_MALFORMED");
    expect(t.engine.replayCache.inFlightCount).toBe(0);
  });

  it("blocks the budget DoS: a replayer with their own payment cannot spend the honest agent's caps", async () => {
    const attacker = createInMemoryEd25519ConcordiumAccount(66, 50_000_000n, 1n);
    const t = await setup({ maxRequestsPerWindow: 2, extraPayers: [attacker] });

    // The attacker captures one honest signed intent before it is sent and pairs it with
    // their own valid payment on the same challenge.
    const zkpHonest = t.freshZkp();
    const captured = await t.harness.signIntentFor(t.engine, {
      challengeId: zkpHonest.challengeId,
      intentSummary: "honest",
    });
    const hijack = await t.engine.evaluateProtectedRequest({
      ...t.baseReq(zkpHonest, await t.payFrom(attacker), "honest"),
      requestIntent: captured,
    });
    expect(hijack.httpStatus).toBe(403);
    expect(hijack.reasonCode).toBe("INTENT_PAYMENT_MISMATCH");

    // Then they replay it on fresh challenges. Under the old static proof each of these
    // would have settled and counted against the honest agent's velocity cap of 2.
    for (let i = 0; i < 4; i++) {
      const zkp = t.freshZkp();
      const res = await t.engine.evaluateProtectedRequest({
        ...t.baseReq(zkp, await t.payFrom(attacker), "honest"),
        requestIntent: { ...captured },
      });
      expect(res.httpStatus).toBe(403);
      expect(res.reasonCode).toBe("INTENT_CONTEXT_MISMATCH");
    }

    // The honest agent still has its full velocity budget of 2 calls.
    for (let i = 0; i < 2; i++) {
      const zkp = t.freshZkp();
      const ok = await t.engine.evaluateProtectedRequest({
        ...t.baseReq(zkp, await t.payFrom(t.harness.payerAcct), `honest #${i}`),
        requestIntent: await t.harness.signIntentFor(t.engine, {
          challengeId: zkp.challengeId,
          intentSummary: `honest #${i}`,
        }),
      });
      expect(ok.ok, `honest call ${i}`).toBe(true);
    }
    expect(attacker.nonce).toBe(1n);
  });

  it("accepts a signed intent over HTTP and answers promptly when intentSummary is missing", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });
    const { app } = createAegisGatewayApp({
      engine,
      allowSimulatedZkpFixtures: true,
      mockRegistry: {
        [harness.tokenAddress]: { record: harness.validRecord, cardRawText: harness.cardRawText },
      },
    });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const post = (body: unknown) =>
      fetch(`${baseUrl}${RESOURCE}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    try {
      const common = {
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      };
      const discovery = await post(common);
      expect(discovery.status).toBe(402);
      const discoveryBody = (await discovery.json()) as {
        paymentRequired: {
          extensions: { aegisRequestIntent: { domain: string; version: string } };
        };
      };
      expect(discoveryBody.paymentRequired.extensions.aegisRequestIntent.domain).toBe(
        "AEGIS402_INTENT",
      );

      const badType = await post({ ...common, intentSummary: 42 });
      expect(badType.status).toBe(400);

      const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
        policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
        holderAccount: harness.ownerAcct,
        provesMinAge: 30,
      });
      const paymentPayload = await buildSponsoredCcdPaymentPayload({
        senderAddress: harness.payerAcct.accountAddress,
        senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
        senderNonce: harness.payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: engine.priceAtomic,
        network: engine.networkCaip2,
      });
      const paid = await post({
        ...common,
        intentSummary: "HTTP signed intent",
        zkpPresentation: zkp,
        paymentPayload,
        requestIntent: await harness.signIntentFor(engine, {
          challengeId: zkp.challengeId,
          intentSummary: "HTTP signed intent",
        }),
      });
      expect(paid.status).toBe(200);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
