import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  Aegis402FirewallEngine,
  buildLocalCis8CanonicalBytesHex,
  buildSponsoredCcdPaymentPayload,
  createMatchedTrustedAgentScenario,
  executeBreakerScenario,
  signCis8WithEvmKey,
  signCis8WithSolanaKey,
  verifyArticle12RecordIntegrity,
  type Article12AuditRecord,
  type BreakerAttackId,
} from "@aegis402/core";
import { createAegisGatewayApp } from "@aegis402/gateway";

async function startTestServer() {
  const { app, engine } = createAegisGatewayApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    engine,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("Aegis402 Gateway Firewall, Sponsored @x402/concordium & Breaker Lab", () => {
  let srv: Awaited<ReturnType<typeof startTestServer>>;

  beforeAll(async () => {
    srv = await startTestServer();
  });

  afterAll(async () => {
    await srv.close();
  });

  it("allows valid EVM & Solana agents with CIS-8004 badge + CIS-8 key + ZKP + sponsored x402 CCD tx and emits intact EU AI Act Art. 12 records", async () => {
    for (const chain of ["evm", "solana"] as const) {
      const harness = await createMatchedTrustedAgentScenario(chain);
      const engine = new Aegis402FirewallEngine({
        network: "testnet",
        payToAddress: harness.payToAcct,
        offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
      });

      // Unauthenticated protected call returns HTTP 402 with ZKP + x402 requirements
      const challengeRes = await engine.evaluateProtectedRequest(
        await harness.attachIntent(engine, {
          resourcePath: "/api/protected/alpha-signal",
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          intentSummary: `Step 1 discovery probe (${chain})`,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      );
      expect(challengeRes.ok).toBe(false);
      expect(challengeRes.httpStatus).toBe(402);
      expect(challengeRes.paymentRequired?.accepts[0]?.extra.feePayer).toBe(
        harness.sponsorAcct.accountAddress,
      );

      // Sign fresh ZKP presentation & real Concordium V1 sponsored transfer tx
      const zkpPolicy = challengeRes.paymentRequired!.extensions.concordiumZkpPolicy as never;
      const zkpPres = engine.zkpGate.buildDeterministicFixturePresentation({
        policy: zkpPolicy,
        holderAccount: harness.ownerAcct,
        provesMinAge: 21,
      });

      const canon = buildLocalCis8CanonicalBytesHex({
        concordiumAccount: harness.ownerAcct,
        namespace: chain === "evm" ? "eip155:1" : "solana:mainnet",
        keyType: chain === "evm" ? "secp256k1-uncompressed" : "ed25519",
        publicKeyHex:
          chain === "evm" ? harness.evmId.publicKeyUncompressedHex : harness.solId.publicKeyHex,
      });
      const intentProof =
        chain === "evm"
          ? await signCis8WithEvmKey({
              privateKeyHex: harness.evmId.privateKeyHex,
              concordiumAccount: harness.ownerAcct,
              canonicalBytesHex: canon,
            })
          : signCis8WithSolanaKey({
              identity: harness.solId,
              concordiumAccount: harness.ownerAcct,
              canonicalBytesHex: canon,
            });

      const x402Payload = await buildSponsoredCcdPaymentPayload({
        senderAddress: harness.payerAcct.accountAddress,
        senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
        senderNonce: harness.payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: engine.priceMicroCcd,
        network: engine.networkCaip2,
      });

      const allowRes = await engine.evaluateProtectedRequest(
        await harness.attachIntent(engine, {
          resourcePath: "/api/protected/alpha-signal",
          tokenAddress: harness.tokenAddress,
          intentProof,
          intentSummary: `Step 2 verified sponsored call (${chain})`,
          zkpPresentation: zkpPres,
          paymentPayload: x402Payload,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      );

      expect(allowRes.ok).toBe(true);
      expect(allowRes.httpStatus).toBe(200);
      expect(allowRes.paymentReceipt?.settled).toBe(true);
      expect(allowRes.paymentReceipt?.mode).toBe("facilitator-verified-simulated");
      expect(allowRes.paymentReceipt?.feeSponsorAccount).toBe(harness.sponsorAcct.accountAddress);
      expect(allowRes.paymentReceipt?.transactionHash).toMatch(/^[0-9a-f]{64}$/);
      expect(allowRes.auditRecord.decision).toBe("ALLOW");
      expect(verifyArticle12RecordIntegrity(allowRes.auditRecord)).toBe(true);
      expect(allowRes.auditRecord.actionIntent.requestIntent.status).toBe("VERIFIED");
      expect(allowRes.auditRecord.actionIntent.requestIntent.intentSummarySigned).toBe(true);
      expect(allowRes.auditRecord.actionIntent.intentSignatureHex).not.toBe(
        allowRes.auditRecord.actionIntent.cis8BindingSignatureHex,
      );
    }
  });

  it("enforces fail-closed protection across all 6 Adversarial Breaker Lab exploits", async () => {
    const attacks: Array<{ id: BreakerAttackId; expectedStatus: number; expectedReason: string }> =
      [
        { id: "rogue-unbound-key", expectedStatus: 403, expectedReason: "UNVERIFIED_EXTERNAL_KEY" },
        { id: "tampered-agent-card", expectedStatus: 403, expectedReason: "CARD_HASH_MISMATCH" },
        { id: "revoked-agent-badge", expectedStatus: 403, expectedReason: "BADGE_REVOKED" },
        { id: "invalid-zkp-challenge", expectedStatus: 403, expectedReason: "MIN_AGE_NOT_MET" },
        {
          id: "expired-overamount-x402",
          expectedStatus: 402,
          expectedReason: "transaction_expired",
        },
        {
          id: "replayed-intent-signature",
          expectedStatus: 403,
          expectedReason: "INTENT_PAYMENT_MISMATCH",
        },
      ];

    for (const atk of attacks) {
      const res = await executeBreakerScenario(srv.engine, atk.id);
      expect(res.blocked).toBe(true);
      expect(res.actualHttpStatus).toBe(atk.expectedStatus);
      expect(res.actualReasonCode).toBe(atk.expectedReason);
    }

    // Also test under-payment rejection via direct @x402/concordium 9-rule facilitator
    const harness = await createMatchedTrustedAgentScenario("evm");
    const underpayEngine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      priceMicroCcd: "500000",
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });
    const wrongPayload = await buildSponsoredCcdPaymentPayload({
      senderAddress: harness.payerAcct.accountAddress,
      senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
      senderNonce: harness.payerAcct.nonce,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: "1000", // << 500000 required
      network: underpayEngine.networkCaip2,
    });
    const reqs = await underpayEngine.buildPaymentRequirements();
    const verifyRes = await underpayEngine.facilitatorScheme.verify(wrongPayload, reqs);
    expect(verifyRes.isValid).toBe(false);
    expect(verifyRes.invalidReason).toContain("amount_mismatch");
  });

  it("serves HTTP endpoints (/health, /.well-known/agent-card.json, 402 GET, /api/demo/sponsored-call, /api/breaker/run, /api/audit/export)", async () => {
    const health = await fetch(`${srv.baseUrl}/health`);
    expect(health.status).toBe(200);
    const healthJson = (await health.json()) as { network: string; cis8004: { index: number } };
    expect(healthJson.network).toBe("testnet");
    expect(healthJson.cis8004.index).toBe(12802);

    const card = await fetch(`${srv.baseUrl}/.well-known/agent-card.json`);
    expect(card.status).toBe(200);
    expect(card.headers.get("x-aegis402-card-sha256")).toMatch(/^[0-9a-f]{64}$/);

    const get402 = await fetch(`${srv.baseUrl}/api/protected/alpha-signal`);
    expect(get402.status).toBe(402);
    expect(get402.headers.get("payment-required")).toBeTruthy();

    const demo = await fetch(`${srv.baseUrl}/api/demo/sponsored-call`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ chain: "solana", minAge: 18 }),
    });
    expect(demo.status).toBe(200);
    const demoJson = (await demo.json()) as { ok: boolean; payment: { settled: boolean } };
    expect(demoJson.ok).toBe(true);
    expect(demoJson.payment.settled).toBe(true);

    const brk = await fetch(`${srv.baseUrl}/api/breaker/run`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ attackId: "tampered-agent-card" }),
    });
    expect(brk.status).toBe(200);
    const brkJson = (await brk.json()) as { blocked: boolean; actualReasonCode: string };
    expect(brkJson.blocked).toBe(true);
    expect(brkJson.actualReasonCode).toBe("CARD_HASH_MISMATCH");

    const exp = await fetch(`${srv.baseUrl}/api/audit/export`);
    expect(exp.status).toBe(200);
    const expJson = (await exp.json()) as {
      totalRecords: number;
      records: Article12AuditRecord[];
    };
    expect(expJson.totalRecords).toBeGreaterThanOrEqual(2);
    expect(expJson.records.every((r) => verifyArticle12RecordIntegrity(r))).toBe(true);
  });
});
