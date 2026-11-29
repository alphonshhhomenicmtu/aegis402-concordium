import crypto from "node:crypto";
import { AccountAddress } from "@concordium/web-sdk";
import { describe, expect, it } from "vitest";
import {
  Aegis402FirewallEngine,
  buildSponsoredCcdPaymentPayload,
  canonicalConcordiumAccount,
  computeWalletZkpBindingDigest,
  createInMemoryEd25519ConcordiumAccount,
  createMatchedTrustedAgentScenario,
  createOfflineFacilitatorSigner,
  validatePaymentAuthorizationBindings,
  verifyArticle12RecordIntegrity,
  ZkpVerifyAccessGate,
} from "@aegis402/core";

const RESOURCE = "/api/protected/alpha-signal";

function aliasOf(address: string, counter: number): string {
  return AccountAddress.getAlias(AccountAddress.fromBase58(address), counter).address;
}

async function makeEngine(opts?: { payToAddress?: string; zkpGate?: ZkpVerifyAccessGate }) {
  const harness = await createMatchedTrustedAgentScenario("evm");
  const payerAcct = createInMemoryEd25519ConcordiumAccount(22, 500_000_000n, 1n);
  const { signer } = createOfflineFacilitatorSigner({
    sponsorAccount: harness.sponsorAcct,
    knownAccounts: [payerAcct],
  });
  const engine = new Aegis402FirewallEngine({
    network: "testnet",
    payToAddress: opts?.payToAddress ?? harness.payToAcct,
    offlineFacilitatorSigner: signer,
    zkpGate: opts?.zkpGate,
  });
  const fixtureZkp = () =>
    engine.zkpGate.buildDeterministicFixturePresentation({
      policy: engine.zkpGate.issueChallenge({ minAge: 18 }),
      holderAccount: harness.ownerAcct,
      provesMinAge: 21,
    });
  return { harness, payerAcct, engine, fixtureZkp };
}

describe("Opus red-team 2026-11-29 — fail-closed regressions", () => {
  it("rejects a wallet-zkp presentation signed by a key the submitter chose (forged age/residency proof)", async () => {
    const { harness, engine } = await makeEngine();
    const policy = engine.zkpGate.issueChallenge({ minAge: 21 });

    // Attacker mints a fresh Ed25519 key and signs a fully bound digest claiming age 99.
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubHex = Buffer.from(
      publicKey.export({ format: "der", type: "spki" }).subarray(-32),
    ).toString("hex");
    const claims = {
      challengeId: policy.challengeId,
      challengeHex: policy.challengeHex,
      holderAccount: harness.ownerAcct,
      provesMinAge: 99,
      provesEuResidency: false,
      countryOfResidence: "CH",
      network: "testnet" as const,
    };
    const digest = computeWalletZkpBindingDigest(claims);
    const forged = {
      ...claims,
      credentialId: "cred_forged",
      issuerId: "Self-issued",
      presentationDigestHex: digest,
      mode: "wallet-zkp" as const,
      signerPublicKeyHex: pubHex,
      signatureHex: crypto.sign(null, Buffer.from(digest, "hex"), privateKey).toString("hex"),
    };

    const res = engine.zkpGate.verifyPresentation(forged);
    expect(res.valid).toBe(false);
    expect(res.reasonCode).toBe("UNTRUSTED_ZKP_SIGNER");
    expect(res.errorCode).toBe("ERR_INVALID_PROOF");

    // The same proof passes only once the operator pins that key as a trust anchor for the holder.
    const anchored = new ZkpVerifyAccessGate({
      resolveTrustedWalletSignerKeys: (acct) =>
        acct === harness.ownerAcct ? [pubHex.toUpperCase()] : [],
    });
    const p2 = anchored.issueChallenge({ minAge: 21 });
    const c2 = { ...claims, challengeId: p2.challengeId, challengeHex: p2.challengeHex };
    const d2 = computeWalletZkpBindingDigest(c2);
    const ok = anchored.verifyPresentation({
      ...forged,
      ...c2,
      presentationDigestHex: d2,
      signatureHex: crypto.sign(null, Buffer.from(d2, "hex"), privateKey).toString("hex"),
    });
    expect(ok.valid).toBe(true);
    expect(ok.attestation).toBe("wallet-zkp");
  });

  it("denies a CIS-8 proof whose concordiumAccount is not the badge owner", async () => {
    const { harness, payerAcct, engine, fixtureZkp } = await makeEngine();
    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: RESOURCE,
        tokenAddress: harness.tokenAddress,
        intentProof: { ...harness.intentProof, concordiumAccount: payerAcct.accountAddress },
        intentSummary: "Owner substitution",
        zkpPresentation: fixtureZkp(),
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(403);
    expect(res.reasonCode).toBe("CIS8_OWNER_MISMATCH");
    expect(res.auditRecord.decision).toBe("DENY");
    expect(verifyArticle12RecordIntegrity(res.auditRecord)).toBe(true);
  });

  it("ignores client-inflated accepted.maxTimeoutSeconds and rejects an over-long expiry", async () => {
    const { harness, payerAcct, engine, fixtureZkp } = await makeEngine();
    const nowSec = Math.floor(Date.now() / 1000);
    const payment = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
      expiryEpochSeconds: nowSec + 500, // inside the SDK 600 s cap, outside the 120 s server window
      maxTimeoutSeconds: 600,
    });
    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: RESOURCE,
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Expiry window inflation",
        zkpPresentation: fixtureZkp(),
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res.ok).toBe(false);
    expect(res.reasonCode).toBe("expiry_too_far_in_future");
    expect(res.errorCode).toBe("ERR_EXPIRED");
  });

  it("rejects a payTo that is an alias of the sender account (Rule 4 alias bypass)", async () => {
    const payer = createInMemoryEd25519ConcordiumAccount(22, 500_000_000n, 1n);
    const payToAlias = aliasOf(payer.accountAddress, 7);
    expect(payToAlias).not.toBe(payer.accountAddress);
    const { harness, engine, fixtureZkp } = await makeEngine({ payToAddress: payToAlias });

    const payment = await buildSponsoredCcdPaymentPayload({
      senderAddress: payer.accountAddress,
      senderPrivateKeyHex: payer.privateKeyHex,
      senderNonce: 1n,
      payTo: payToAlias,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });
    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: RESOURCE,
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Alias self-transfer",
        zkpPresentation: fixtureZkp(),
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res.ok).toBe(false);
    expect(res.reasonCode).toBe("sender_as_recipient");
  });

  it("derives the same (sender, nonce) replay key for every alias of the sender", async () => {
    const { harness, payerAcct, engine } = await makeEngine();
    const requirements = await engine.buildPaymentRequirements();
    const build = (sender: string) =>
      buildSponsoredCcdPaymentPayload({
        senderAddress: sender,
        senderPrivateKeyHex: payerAcct.privateKeyHex,
        senderNonce: 5n,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: engine.priceAtomic,
        network: engine.networkCaip2,
      });
    const base = validatePaymentAuthorizationBindings(
      await build(payerAcct.accountAddress),
      requirements,
    );
    const alias = validatePaymentAuthorizationBindings(
      await build(aliasOf(payerAcct.accountAddress, 42)),
      requirements,
    );
    expect(base.valid).toBe(true);
    expect(alias.valid).toBe(true);
    expect(alias.replayKeys?.[0]).toBe(base.replayKeys?.[0]);
    expect(base.replayKeys?.[0]).toContain(canonicalConcordiumAccount(payerAcct.accountAddress)!);
  });

  it("rejects a forged transaction (nonce edited after signing) and releases the replay lock", async () => {
    const { harness, payerAcct, engine, fixtureZkp } = await makeEngine();
    const payment = await buildSponsoredCcdPaymentPayload({
      senderAddress: payerAcct.accountAddress,
      senderPrivateKeyHex: payerAcct.privateKeyHex,
      senderNonce: 1n,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });
    const tx = (payment.payload as { signedTransaction: { header: { nonce: unknown } } })
      .signedTransaction;
    tx.header.nonce = typeof tx.header.nonce === "string" ? "2" : 2;

    const res = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: RESOURCE,
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Forged signature",
        zkpPresentation: fixtureZkp(),
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(402);
    expect(res.paymentReceipt).toBeUndefined();
    expect(engine.replayCache.inFlightCount).toBe(0);
    expect(engine.replayCache.size).toBe(0);
  });
});
