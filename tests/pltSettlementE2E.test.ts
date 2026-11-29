import http from "node:http";
import { describe, expect, it } from "vitest";
import {
  Aegis402FirewallEngine,
  buildSponsoredPltPaymentPayload,
  createInMemoryEd25519ConcordiumAccount,
  createMatchedTrustedAgentScenario,
  createOfflineFacilitatorSigner,
  encodePaymentSignatureHeader,
  verifyArticle12RecordIntegrity,
  type X402SponsoredPaymentReceipt,
  type ZkpChallengePolicy,
} from "@aegis402/core";
import { createAegisGatewayApp } from "@aegis402/gateway";

describe("Concordium PLT (USDR / EURR) Sponsored x402 Settlement End-to-End", () => {
  it("completes full E2E HTTP 402 Payment Required -> ZK-ID verify -> USDR PLT settle -> 200 OK receipt flow", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      paymentAsset: "USDR",
      priceAtomic: "500000", // 0.50 USDR (6 decimals)
      enforceSanctionsDenylist: true,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });

    const { app } = createAegisGatewayApp({
      engine,
      allowSimulatedZkpFixtures: true,
      mockRegistry: {
        [harness.tokenAddress]: {
          record: harness.validRecord,
          cardRawText: harness.cardRawText,
        },
      },
    });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

    try {
      // Step 1: Unpaid discovery request -> HTTP 402 + PAYMENT-REQUIRED header with USDR & ZKP policy
      const step1 = await fetch(`${baseUrl}/api/protected/alpha-signal`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-aegis-session-id": "e2e-plt-session-1",
        },
        body: JSON.stringify({
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          intentSummary: "Step 1 discovery probe for USDR PLT resource",
          minAge: 21,
          enforceSanctionsDenylist: true,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      });
      expect(step1.status).toBe(402);
      const paymentReqHeaderB64 = step1.headers.get("payment-required");
      expect(paymentReqHeaderB64).toBeTruthy();

      const decodedChallenge = JSON.parse(
        Buffer.from(paymentReqHeaderB64!, "base64").toString("utf8"),
      ) as {
        accepts: Array<{
          asset: string;
          amount: string;
          payTo: string;
          extra: { feePayer: string };
        }>;
        extensions: { concordiumZkpPolicy: ZkpChallengePolicy };
      };
      expect(decodedChallenge.accepts[0]?.asset).toBe("USDR");
      expect(decodedChallenge.accepts[0]?.amount).toBe("500000");
      expect(decodedChallenge.accepts[0]?.extra.feePayer).toBe(harness.sponsorAcct.accountAddress);

      // Step 2: Construct session-bound ZK-ID presentation + V1 Sponsored USDR TokenUpdate CBOR payload
      const zkpPres = engine.zkpGate.buildDeterministicFixturePresentation({
        policy: decodedChallenge.extensions.concordiumZkpPolicy,
        holderAccount: harness.ownerAcct,
        provesMinAge: 26,
        countryOfResidence: "CH",
        nationality: "CH",
      });

      const usdrPayload = await buildSponsoredPltPaymentPayload({
        senderAddress: harness.payerAcct.accountAddress,
        senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
        senderNonce: harness.payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        tokenId: "USDR",
        amountAtomic: "500000",
        decimals: 6,
        network: engine.networkCaip2,
      });

      // Step 3: Retry HTTP request with PAYMENT-SIGNATURE header -> 200 OK + PAYMENT-RESPONSE receipt
      const step2 = await fetch(`${baseUrl}/api/protected/alpha-signal`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-aegis-session-id": "e2e-plt-session-1",
          "payment-signature": encodePaymentSignatureHeader(usdrPayload),
        },
        body: JSON.stringify({
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          intentSummary: "Step 2 USDR PLT sponsored settlement",
          requestIntent: await harness.signIntentFor(engine, {
            challengeId: zkpPres.challengeId,
            intentSummary: "Step 2 USDR PLT sponsored settlement",
          }),
          minAge: 21,
          enforceSanctionsDenylist: true,
          zkpPresentation: zkpPres,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      });

      expect(step2.status).toBe(200);
      const paymentResponseHeader = step2.headers.get("payment-response");
      expect(paymentResponseHeader).toBeTruthy();

      const receipt = JSON.parse(
        Buffer.from(paymentResponseHeader!, "base64").toString("utf8"),
      ) as X402SponsoredPaymentReceipt;
      expect(receipt.settled).toBe(true);
      expect(receipt.asset).toBe("USDR");
      expect(receipt.amountAtomic).toBe("500000");
      expect(receipt.payerAccount).toBe(harness.payerAcct.accountAddress);
      expect(receipt.payToAccount).toBe(harness.payToAcct);
      expect(receipt.feeSponsorAccount).toBe(harness.sponsorAcct.accountAddress);
      expect(receipt.transactionHash).toMatch(/^[0-9a-f]{64}$/);
      expect(receipt.explorerUrl).toContain("https://ccdexplorer.io/testnet/transaction/");

      const jsonBody = (await step2.json()) as {
        ok: boolean;
        data: { settlementAsset: string };
      };
      expect(jsonBody.ok).toBe(true);
      expect(jsonBody.data.settlementAsset).toBe("USDR");

      // Verify payer USDR balance decreased and nonce incremented
      expect(harness.payerAcct.tokenBalances?.USDR).toBe(99_500_000n);
      expect(harness.payerAcct.nonce).toBe(2n);
      expect(verifyArticle12RecordIntegrity(engine.auditLedger.list(1)[0]!)).toBe(true);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("settles Concordium EURR PLT for a Solana Ed25519 CIS-8 bound agent", async () => {
    const harness = await createMatchedTrustedAgentScenario("solana");
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      paymentAsset: "EURR",
      priceAtomic: "750000", // 0.75 EURR
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });

    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18, requireEuResidency: true }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 29,
      provesEuResidency: true,
    });

    const eurrPayload = await buildSponsoredPltPaymentPayload({
      senderAddress: harness.payerAcct.accountAddress,
      senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
      senderNonce: harness.payerAcct.nonce,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      tokenId: "EURR",
      amountAtomic: "750000",
      decimals: 6,
      network: engine.networkCaip2,
    });

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Solana agent EURR PLT settlement",
        requireEuResidency: true,
        zkpPresentation: zkp,
        paymentPayload: eurrPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(res.ok).toBe(true);
    expect(res.httpStatus).toBe(200);
    expect(res.paymentReceipt?.asset).toBe("EURR");
    expect(res.paymentReceipt?.amountAtomic).toBe("750000");
    expect(harness.payerAcct.tokenBalances?.EURR).toBe(99_250_000n);
  });

  it("rejects PLT TokenUpdate when payer PLT token balance is insufficient", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const lowPltPayer = createInMemoryEd25519ConcordiumAccount(66, 50_000_000n, 1n, {
      USDR: 100n, // << 500,000 required
    });
    const { signer } = createOfflineFacilitatorSigner({
      sponsorAccount: harness.sponsorAcct,
      knownAccounts: [lowPltPayer],
    });
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      paymentAsset: "USDR",
      priceAtomic: "500000",
      offlineFacilitatorSigner: signer,
    });

    const zkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 22,
    });
    const usdrPayload = await buildSponsoredPltPaymentPayload({
      senderAddress: lowPltPayer.accountAddress,
      senderPrivateKeyHex: lowPltPayer.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      tokenId: "USDR",
      amountAtomic: "500000",
      decimals: 6,
      network: engine.networkCaip2,
    });

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Underfunded PLT balance check",
        zkpPresentation: zkp,
        paymentPayload: usdrPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );

    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(402);
    expect(res.reasonCode).toBe("preflight_insufficient_token_funds");
    expect(res.errorCode).toBe("ERR_PAYMENT_INVALID");
  });

  it("rejects PLT TokenUpdate with wrong token decimals or corrupted CBOR operations", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      paymentAsset: "USDR",
      priceAtomic: "500000",
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });

    // Wrong decimals (2 instead of chain-authoritative 6 for USDR)
    const wrongDecimalsPayload = await buildSponsoredPltPaymentPayload({
      senderAddress: harness.payerAcct.accountAddress,
      senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      tokenId: "USDR",
      amountAtomic: "500000",
      decimals: 2,
      network: engine.networkCaip2,
    });
    const zkp1 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 22,
    });
    const res1 = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Wrong PLT decimals attack",
        zkpPresentation: zkp1,
        paymentPayload: wrongDecimalsPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res1.ok).toBe(false);
    expect(res1.reasonCode).toBe("invalid_token_amount_decimals");
    expect(res1.errorCode).toBe("ERR_PAYMENT_INVALID");

    // Corrupted CBOR hex inside operations
    const corruptedCborPayload = structuredClone(wrongDecimalsPayload);
    (
      corruptedCborPayload.payload as {
        signedTransaction: { payload: { operations: string } };
      }
    ).signedTransaction.payload.operations = "deadbeef";
    const zkp2 = engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 22,
    });
    const res2 = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Corrupted CBOR PLT payload",
        zkpPresentation: zkp2,
        paymentPayload: corruptedCborPayload,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res2.ok).toBe(false);
    expect(res2.reasonCode).toBe("invalid_token_operations");
    expect(res2.errorCode).toBe("ERR_PAYMENT_INVALID");
  });
});
