import { describe, expect, it } from "vitest";
import { makeTestnetFixtureAddress, ZkpVerifyAccessGate } from "@aegis402/core";

describe("Concordium ZKP Verify & Access Gate (IdStatementBuilder)", () => {
  it("issues valid IdStatement challenges, verifies presentations, and blocks replay, expiry, underage, and EU residency gaps", () => {
    let nowMs = Date.parse("2026-11-26T12:00:00.000Z");
    const gate = new ZkpVerifyAccessGate(() => nowMs);
    const holder = makeTestnetFixtureAddress(42);

    const policy = gate.issueChallenge({
      minAge: 18,
      requireEuResidency: true,
      ttlMs: 60_000,
    });
    expect(policy.statementJson.length).toBe(2);

    // Underage proof fails
    const underage = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 17,
      provesEuResidency: true,
    });
    const underageRes = gate.verifyPresentation(underage);
    expect(underageRes.valid).toBe(false);
    expect(underageRes.reasonCode).toBe("MIN_AGE_NOT_MET");

    // Missing EU residency fails
    const nonEu = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 25,
      provesEuResidency: false,
    });
    const nonEuRes = gate.verifyPresentation(nonEu);
    expect(nonEuRes.valid).toBe(false);
    expect(nonEuRes.reasonCode).toBe("EU_RESIDENCY_NOT_MET");

    // Invalid holder account fails
    const badHolder = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: "0xNotAConcordiumAccount",
      provesMinAge: 25,
      provesEuResidency: true,
    });
    expect(gate.verifyPresentation(badHolder).reasonCode).toBe("INVALID_HOLDER_ACCOUNT");

    // Valid presentation succeeds once and rejects replay
    const valid = gate.buildDeterministicFixturePresentation({
      policy,
      holderAccount: holder,
      provesMinAge: 25,
      provesEuResidency: true,
    });
    const okRes = gate.verifyPresentation(valid);
    expect(okRes.valid).toBe(true);
    expect(okRes.reasonCode).toBe("VERIFIED");
    expect(okRes.statementValid).toBe(true);

    const replayRes = gate.verifyPresentation(valid);
    expect(replayRes.valid).toBe(false);
    expect(replayRes.reasonCode).toBe("CHALLENGE_REPLAYED");

    // Expired challenge fails
    const policy2 = gate.issueChallenge({ minAge: 18, ttlMs: 1_000 });
    nowMs += 5_000;
    const stalePres = gate.buildDeterministicFixturePresentation({
      policy: policy2,
      holderAccount: holder,
      provesMinAge: 21,
    });
    const expRes = gate.verifyPresentation(stalePres);
    expect(expRes.valid).toBe(false);
    expect(expRes.reasonCode).toBe("CHALLENGE_EXPIRED");
  });
});
