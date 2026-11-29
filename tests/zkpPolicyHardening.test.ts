import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  Aegis402FirewallEngine,
  buildSponsoredCcdPaymentPayload,
  createMatchedTrustedAgentScenario,
  DEFAULT_SANCTIONED_JURISDICTIONS,
  makeTestnetFixtureAddress,
  verifyArticle12RecordIntegrity,
  computeWalletZkpBindingDigest,
  ZkpVerifyAccessGate,
} from "@aegis402/core";
import { verifyIdstatement } from "@concordium/web-sdk";

describe("Concordium Web3 ID / ZK Attribute Proof Policy Hardening", () => {
  it("enforces age >= 18 and >= 21 thresholds and returns deterministic ERR_UNDERAGE", () => {
    const gate = new ZkpVerifyAccessGate();
    const holder = makeTestnetFixtureAddress(12);

    const policy18 = gate.issueChallenge({ minAge: 18 });
    const pres17 = gate.buildDeterministicFixturePresentation({
      policy: policy18,
      holderAccount: holder,
      provesMinAge: 17,
    });
    const res17 = gate.verifyPresentation(pres17);
    expect(res17.valid).toBe(false);
    expect(res17.reasonCode).toBe("MIN_AGE_NOT_MET");
    expect(res17.errorCode).toBe("ERR_UNDERAGE");

    const policy21 = gate.issueChallenge({ minAge: 21 });
    const pres20 = gate.buildDeterministicFixturePresentation({
      policy: policy21,
      holderAccount: holder,
      provesMinAge: 20,
    });
    const res20 = gate.verifyPresentation(pres20);
    expect(res20.valid).toBe(false);
    expect(res20.errorCode).toBe("ERR_UNDERAGE");

    const pres21 = gate.buildDeterministicFixturePresentation({
      policy: policy21,
      holderAccount: holder,
      provesMinAge: 21,
    });
    const res21 = gate.verifyPresentation(pres21);
    expect(res21.valid).toBe(true);
    expect(res21.reasonCode).toBe("VERIFIED");
  });

  it("blocks OFAC / sanctioned ISO-3166 jurisdictions in residence or nationality with ERR_JURISDICTION_BLOCKED", () => {
    const gate = new ZkpVerifyAccessGate();
    const holder = makeTestnetFixtureAddress(14);

    const policy = gate.issueChallenge({
      minAge: 18,
      enforceSanctionsDenylist: true,
    });
    expect(policy.blockedJurisdictions).toEqual([...DEFAULT_SANCTIONED_JURISDICTIONS].sort());
    expect(verifyIdstatement(policy.statementJson as never)).toBe(true);

    // Blocked countryOfResidence (KP)
    const kpPres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 25,
      countryOfResidence: "KP",
      nationality: "KP",
    });
    const kpRes = gate.verifyPresentation(kpPres);
    expect(kpRes.valid).toBe(false);
    expect(kpRes.reasonCode).toBe("ERR_JURISDICTION_BLOCKED");
    expect(kpRes.errorCode).toBe("ERR_JURISDICTION_BLOCKED");

    // Permitted residence (CH) but sanctioned nationality (IR) -> still blocked!
    const dualPres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 25,
      countryOfResidence: "CH",
      nationality: "IR",
    });
    const dualRes = gate.verifyPresentation(dualPres);
    expect(dualRes.valid).toBe(false);
    expect(dualRes.errorCode).toBe("ERR_JURISDICTION_BLOCKED");

    // Missing countryOfResidence when sanctions denylist is active -> fail-closed!
    const missingCountryPres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 25,
    });
    expect(gate.verifyPresentation(missingCountryPres).errorCode).toBe("ERR_JURISDICTION_BLOCKED");

    // Compliant jurisdiction (CH / CH) succeeds
    const okPres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 25,
      countryOfResidence: "CH",
      nationality: "CH",
    });
    expect(gate.verifyPresentation(okPres).valid).toBe(true);
  });

  it("enforces ISO-3166 jurisdiction allowlists and rejects non-allowlisted countries with ERR_JURISDICTION_BLOCKED", () => {
    const gate = new ZkpVerifyAccessGate();
    const holder = makeTestnetFixtureAddress(15);

    const policy = gate.issueChallenge({
      minAge: 18,
      allowedJurisdictions: ["ch", "de", "sg"],
    });
    expect(policy.allowedJurisdictions).toEqual(["CH", "DE", "SG"]);

    const brPres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 30,
      countryOfResidence: "BR",
    });
    const brRes = gate.verifyPresentation(brPres);
    expect(brRes.valid).toBe(false);
    expect(brRes.reasonCode).toBe("ERR_JURISDICTION_BLOCKED");
    expect(brRes.errorCode).toBe("ERR_JURISDICTION_BLOCKED");

    const sgPres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 30,
      countryOfResidence: "SG",
    });
    expect(gate.verifyPresentation(sgPres).valid).toBe(true);
  });

  it("harmonizes combined requireEuResidency + blockedJurisdictions in IdStatementBuilder without duplicate-attribute errors", () => {
    const gate = new ZkpVerifyAccessGate();
    const holder = makeTestnetFixtureAddress(16);

    const policy = gate.issueChallenge({
      minAge: 18,
      requireEuResidency: true,
      enforceSanctionsDenylist: true,
    });
    expect(verifyIdstatement(policy.statementJson as never)).toBe(true);

    const dePres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 28,
      provesEuResidency: true,
      countryOfResidence: "DE",
      nationality: "DE",
    });
    expect(gate.verifyPresentation(dePres).valid).toBe(true);
  });

  it("blocks cross-session, cross-endpoint, cross-agent, and cross-holder ZK proof replay with ERR_REPLAY", () => {
    const gate = new ZkpVerifyAccessGate();
    const holderA = makeTestnetFixtureAddress(21);
    const holderB = makeTestnetFixtureAddress(22);

    const policy = gate.issueChallenge({
      minAge: 18,
      bindingContext: {
        sessionId: "sess-alpha-001",
        resourcePath: "/api/protected/alpha-signal",
        agentAddress: "0x1111111111111111111111111111111111111111",
        expectedHolderAccount: holderA,
      },
    });
    expect(policy.contextHashHex).toMatch(/^[0-9a-f]{64}$/);

    const validPres = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holderA,
      provesMinAge: 25,
    });

    // 1. Replay intercepted proof in a different session -> ERR_REPLAY
    const wrongSession = gate.verifyPresentation(validPres, {
      expectedContext: {
        sessionId: "sess-hijacked-999",
        resourcePath: "/api/protected/alpha-signal",
        agentAddress: "0x1111111111111111111111111111111111111111",
        expectedHolderAccount: holderA,
      },
    });
    expect(wrongSession.valid).toBe(false);
    expect(wrongSession.errorCode).toBe("ERR_REPLAY");
    expect(wrongSession.reasonCode).toBe("ERR_REPLAY");

    // 2. Replay intercepted proof in an anonymous/unbound session -> ERR_REPLAY
    const missingSession = gate.verifyPresentation(validPres, {
      expectedContext: {
        resourcePath: "/api/protected/alpha-signal",
        agentAddress: "0x1111111111111111111111111111111111111111",
        expectedHolderAccount: holderA,
      },
    });
    expect(missingSession.valid).toBe(false);
    expect(missingSession.errorCode).toBe("ERR_REPLAY");

    // 3. Replay on a different protected endpoint -> ERR_REPLAY
    const wrongEndpoint = gate.verifyPresentation(validPres, {
      expectedContext: {
        sessionId: "sess-alpha-001",
        resourcePath: "/api/protected/vault-rebalance",
        agentAddress: "0x1111111111111111111111111111111111111111",
        expectedHolderAccount: holderA,
      },
    });
    expect(wrongEndpoint.valid).toBe(false);
    expect(wrongEndpoint.errorCode).toBe("ERR_REPLAY");

    // 4. Replay by a different external agent key -> ERR_REPLAY
    const wrongAgent = gate.verifyPresentation(validPres, {
      expectedContext: {
        sessionId: "sess-alpha-001",
        resourcePath: "/api/protected/alpha-signal",
        agentAddress: "0x2222222222222222222222222222222222222222",
        expectedHolderAccount: holderA,
      },
    });
    expect(wrongAgent.valid).toBe(false);
    expect(wrongAgent.errorCode).toBe("ERR_REPLAY");

    // 5. Replay against a different CIS-8004 owner account -> ERR_REPLAY
    const wrongHolder = gate.verifyPresentation(validPres, {
      expectedContext: {
        sessionId: "sess-alpha-001",
        resourcePath: "/api/protected/alpha-signal",
        agentAddress: "0x1111111111111111111111111111111111111111",
        expectedHolderAccount: holderB,
      },
    });
    expect(wrongHolder.valid).toBe(false);
    expect(wrongHolder.errorCode).toBe("ERR_REPLAY");

    // 6. Legitimate matching context still succeeds cleanly (failed replay attempts did NOT consume challenge!)
    const ok = gate.verifyPresentation(validPres, {
      expectedContext: {
        sessionId: "sess-alpha-001",
        resourcePath: "/api/protected/alpha-signal",
        agentAddress: "0x1111111111111111111111111111111111111111",
        expectedHolderAccount: holderA,
      },
    });
    expect(ok.valid).toBe(true);
  });

  it("rejects post-signing attribute tampering on fixture presentations with ERR_INVALID_PROOF", () => {
    const gate = new ZkpVerifyAccessGate();
    const holder = makeTestnetFixtureAddress(25);
    const policy = gate.issueChallenge({ minAge: 21, enforceSanctionsDenylist: true });

    // Attacker generates a fixture for age 16 / country KP, then mutates JSON fields to 25 / CH
    const underageSanctioned = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 16,
      countryOfResidence: "KP",
    });
    const tampered = {
      ...underageSanctioned,
      provesMinAge: 25,
      countryOfResidence: "CH",
    };

    const res = gate.verifyPresentation(tampered);
    expect(res.valid).toBe(false);
    expect(res.reasonCode).toBe("ERR_INVALID_PROOF");
    expect(res.errorCode).toBe("ERR_INVALID_PROOF");
  });

  it("verifies authentic Ed25519 wallet-zkp signatures and rejects forged or unsigned wallet-zkp proofs", () => {
    const holder = makeTestnetFixtureAddress(29);
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubHex = Buffer.from(
      publicKey.export({ format: "der", type: "spki" }).subarray(-32),
    ).toString("hex");
    const gate = new ZkpVerifyAccessGate({
      resolveTrustedWalletSignerKeys: (acct) => (acct === holder ? [pubHex] : undefined),
    });
    const policy = gate.issueChallenge({ minAge: 18 });
    const claims = {
      challengeId: policy.challengeId,
      challengeHex: policy.challengeHex,
      holderAccount: holder,
      provesMinAge: 22,
      provesEuResidency: false,
      countryOfResidence: "CH",
      network: "testnet" as const,
    };
    const digestHex = computeWalletZkpBindingDigest(claims);
    const validSigHex = crypto
      .sign(null, Buffer.from(digestHex, "hex"), privateKey)
      .toString("hex");
    const unboundDigest = crypto.createHash("sha256").update("wallet-zkp-commitment").digest("hex");
    const unboundSig = crypto
      .sign(null, Buffer.from(unboundDigest, "hex"), privateKey)
      .toString("hex");

    // Missing signature in wallet-zkp mode -> ERR_INVALID_PROOF
    const unsignedWalletProof = {
      ...claims,
      credentialId: "cred_live_wallet",
      issuerId: "Concordium Testnet Identity Provider",
      presentationDigestHex: digestHex,
      mode: "wallet-zkp" as const,
    };
    expect(gate.verifyPresentation(unsignedWalletProof).errorCode).toBe("ERR_INVALID_PROOF");

    // Signature present but public key omitted -> ERR_INVALID_PROOF
    expect(
      gate.verifyPresentation({ ...unsignedWalletProof, signatureHex: validSigHex }).errorCode,
    ).toBe("ERR_INVALID_PROOF");

    // Valid key over an unbound digest -> ERR_INVALID_PROOF
    expect(
      gate.verifyPresentation({
        ...unsignedWalletProof,
        presentationDigestHex: unboundDigest,
        signatureHex: unboundSig,
        signerPublicKeyHex: pubHex,
      }).errorCode,
    ).toBe("ERR_INVALID_PROOF");

    // Corrupted Ed25519 signature -> ERR_INVALID_PROOF
    const forgedSigProof = {
      ...unsignedWalletProof,
      signatureHex: "00".repeat(64),
      signerPublicKeyHex: pubHex,
    };
    expect(gate.verifyPresentation(forgedSigProof).errorCode).toBe("ERR_INVALID_PROOF");

    const authenticWalletProof = {
      ...unsignedWalletProof,
      signatureHex: validSigHex,
      signerPublicKeyHex: pubHex,
    };

    // Age changed after signing must fail the bound digest before the challenge is consumed.
    const tamperedAge = gate.verifyPresentation({
      ...authenticWalletProof,
      provesMinAge: 99,
    });
    expect(tamperedAge.valid).toBe(false);
    expect(tamperedAge.errorCode).toBe("ERR_INVALID_PROOF");

    // Signature over the bound challenge/age/country digest -> VERIFIED
    const okRes = gate.verifyPresentation(authenticWalletProof);
    expect(okRes.valid).toBe(true);
    expect(okRes.reasonCode).toBe("VERIFIED");
    expect(okRes.attestation).toBe("wallet-zkp");
  });

  it("caps active challenge store size at maxActiveChallenges under challenge flood", () => {
    const gate = new ZkpVerifyAccessGate({ maxActiveChallenges: 5 });
    const issued = Array.from({ length: 12 }, () => gate.issueChallenge({ minAge: 18 }));
    expect(gate.getActiveChallengeCount()).toBeLessThanOrEqual(5);

    // Oldest challenge was evicted cleanly -> CHALLENGE_UNKNOWN / ERR_INVALID_PROOF
    const holder = makeTestnetFixtureAddress(30);
    const evictedPres = gate.buildDeterministicFixturePresentation({
      policy: issued[0]!,
      holderAccount: holder,
      provesMinAge: 20,
    });
    const evictedRes = gate.verifyPresentation(evictedPres);
    expect(evictedRes.valid).toBe(false);
    expect(evictedRes.errorCode).toBe("ERR_INVALID_PROOF");

    // Newest challenge remains active and redeemable
    const newestPres = gate.buildDeterministicFixturePresentation({
      policy: issued[11]!,
      holderAccount: holder,
      provesMinAge: 20,
    });
    expect(gate.verifyPresentation(newestPres).valid).toBe(true);
  });

  it("rejects malformed ISO-3166 country codes and out-of-bounds minAge/ttlMs parameters", () => {
    const gate = new ZkpVerifyAccessGate();
    expect(() => gate.issueChallenge({ minAge: -1 })).toThrow(/minAge/);
    expect(() => gate.issueChallenge({ minAge: 150 })).toThrow(/minAge/);
    expect(() => gate.issueChallenge({ ttlMs: 0 })).toThrow(/ttlMs/);
    expect(() => gate.issueChallenge({ allowedJurisdictions: ["USA"] })).toThrow(/ISO-3166/);
    expect(() =>
      gate.issueChallenge({
        allowedJurisdictions: ["KP"],
        blockedJurisdictions: ["KP"],
      }),
    ).toThrow(/empty after exclusions/);
  });

  it("propagates ERR_JURISDICTION_BLOCKED and cross-session ERR_REPLAY through Aegis402FirewallEngine", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const engine = new Aegis402FirewallEngine({
      network: "testnet",
      payToAddress: harness.payToAcct,
      enforceSanctionsDenylist: true,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });

    const challenge = await engine.issue402Challenge({
      minAge: 21,
      enforceSanctionsDenylist: true,
      bindingContext: {
        sessionId: "sess-grant-audit-1",
        resourcePath: "/api/protected/alpha-signal",
        agentAddress: harness.intentProof.address,
        expectedHolderAccount: harness.ownerAcct,
      },
    });
    const policy = challenge.extensions.concordiumZkpPolicy;

    const payment = await buildSponsoredCcdPaymentPayload({
      senderAddress: harness.payerAcct.accountAddress,
      senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
      senderNonce: harness.payerAcct.nonce,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: engine.priceAtomic,
      network: engine.networkCaip2,
    });

    // Sanctioned country presentation -> HTTP 403 + ERR_JURISDICTION_BLOCKED
    const sanctionedZkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: harness.ownerAcct,
      provesMinAge: 25,
      countryOfResidence: "SY",
      nationality: "SY",
    });
    const blockedJurisdiction = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Sanctioned jurisdiction request",
        sessionId: "sess-grant-audit-1",
        minAge: 21,
        zkpPresentation: sanctionedZkp,
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(blockedJurisdiction.ok).toBe(false);
    expect(blockedJurisdiction.httpStatus).toBe(403);
    expect(blockedJurisdiction.errorCode).toBe("ERR_JURISDICTION_BLOCKED");
    expect(blockedJurisdiction.auditRecord.errorCode).toBe("ERR_JURISDICTION_BLOCKED");
    expect(verifyArticle12RecordIntegrity(blockedJurisdiction.auditRecord)).toBe(true);

    // Cross-session replay of valid ZKP proof -> HTTP 403 + ERR_REPLAY
    const validZkp = engine.zkpGate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: harness.ownerAcct,
      provesMinAge: 25,
      countryOfResidence: "CH",
      nationality: "CH",
    });
    const crossSessionBlocked = await engine.evaluateProtectedRequest(
      await harness.attachIntent(engine, {
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        intentProof: harness.intentProof,
        intentSummary: "Cross-session ZKP replay attempt",
        sessionId: "sess-attacker-hijack",
        minAge: 21,
        zkpPresentation: validZkp,
        paymentPayload: payment,
        customRecord: harness.validRecord,
        customCardRawText: harness.cardRawText,
      }),
    );
    expect(crossSessionBlocked.ok).toBe(false);
    expect(crossSessionBlocked.httpStatus).toBe(403);
    expect(crossSessionBlocked.errorCode).toBe("ERR_REPLAY");
  });
});
