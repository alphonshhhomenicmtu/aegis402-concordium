import { describe, expect, it } from "vitest";
import {
  createInMemoryEd25519ConcordiumAccount,
  createMockBrowserWalletExportJson,
  makeTestnetFixtureAddress,
  runOfflineTestnetPreflight,
  validateConcordiumWalletExport,
  validateThreeAccountTopology,
} from "@aegis402/core";

describe("Concordium Testnet Offline Preflight & 3-Wallet Schema Validator", () => {
  it("runs complete offline preflight (CIS-8004 Update tx + CIS-8 + ZKP + CCD & USDR PLT x402) with 0 errors and 0 leaked keys", async () => {
    const ownerAcct = createInMemoryEd25519ConcordiumAccount(71, 60_000_000n, 1n);
    const payerAcct = createInMemoryEd25519ConcordiumAccount(72, 30_000_000n, 1n, {
      USDR: 50_000_000n,
    });
    const sponsorAcct = createInMemoryEd25519ConcordiumAccount(73, 120_000_000n, 1n);

    const report = await runOfflineTestnetPreflight({
      ownerWalletJson: createMockBrowserWalletExportJson({ account: ownerAcct }),
      payerWalletJson: createMockBrowserWalletExportJson({ account: payerAcct }),
      sponsorWalletJson: createMockBrowserWalletExportJson({ account: sponsorAcct }),
    });

    expect(report.ok).toBe(true);
    expect(report.errors).toEqual([]);
    expect(report.stages.cis8004UpdateTxSigned).toBe(true);
    expect(report.stages.cis8DualKeyProofsVerified).toBe(true);
    expect(report.stages.zkpSanctionsAndAgeVerified).toBe(true);
    expect(report.stages.x402CcdSettled).toBe(true);
    expect(report.stages.x402PltUsdrSettled).toBe(true);
    expect(report.stages.article12AuditIntegrityOk).toBe(true);

    // Ensure private keys NEVER appear anywhere in serialized preflight report
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(ownerAcct.privateKeyHex);
    expect(serialized).not.toContain(payerAcct.privateKeyHex);
    expect(serialized).not.toContain(sponsorAcct.privateKeyHex);
  });

  it("validates authentic Concordium Browser Wallet .export JSON schema and Ed25519 keypair match", async () => {
    const acct = createInMemoryEd25519ConcordiumAccount(75, 25_000_000n, 1n);
    const raw = createMockBrowserWalletExportJson({ account: acct, environment: "testnet" });

    const res = await validateConcordiumWalletExport(raw, "testnet");
    expect(res.summary.valid).toBe(true);
    expect(res.summary.address).toBe(acct.accountAddress);
    expect(res.summary.environment).toBe("testnet");
    expect(res.summary.threshold).toBe(1);
    expect(JSON.stringify(res.summary)).not.toContain(acct.privateKeyHex);
  });

  it("rejects wallet exports with wrong network environment, multisig threshold > 1, mismatched verifyKey, or malformed JSON", async () => {
    const acct = createInMemoryEd25519ConcordiumAccount(76);
    const otherAcct = createInMemoryEd25519ConcordiumAccount(77);

    // Wrong environment (mainnet wallet dropped into testnet script)
    const mainnetJson = createMockBrowserWalletExportJson({
      account: acct,
      environment: "mainnet",
    });
    const wrongEnv = await validateConcordiumWalletExport(mainnetJson, "testnet");
    expect(wrongEnv.summary.valid).toBe(false);
    expect(wrongEnv.summary.error).toContain("environment mismatch");

    // Threshold > 1
    const multisigJson = createMockBrowserWalletExportJson({
      account: acct,
      environment: "testnet",
      threshold: 2,
    });
    const badThreshold = await validateConcordiumWalletExport(multisigJson, "testnet");
    expect(badThreshold.summary.valid).toBe(false);
    expect(badThreshold.summary.error).toContain("threshold");

    // Mismatched signKey vs verifyKey
    const mismatchedObj = JSON.parse(
      createMockBrowserWalletExportJson({ account: acct, environment: "testnet" }),
    );
    mismatchedObj.value.accountKeys.keys["0"].keys["0"].verifyKey = otherAcct.publicKeyHex;
    const mismatchRes = await validateConcordiumWalletExport(JSON.stringify(mismatchedObj), "testnet");
    expect(mismatchRes.summary.valid).toBe(false);
    expect(mismatchRes.summary.error).toContain("mismatch");

    // Malformed JSON
    expect((await validateConcordiumWalletExport("{broken", "testnet")).summary.valid).toBe(false);
  });

  it("rejects invalid 3-account topology where payer == sponsor, sponsor == payTo, or payer == payTo", () => {
    const a1 = makeTestnetFixtureAddress(81);
    const a2 = makeTestnetFixtureAddress(82);

    const samePayerSponsor = validateThreeAccountTopology({
      ownerAddress: a1,
      payerAddress: a2,
      sponsorAddress: a2,
    });
    expect(samePayerSponsor.valid).toBe(false);
    expect(samePayerSponsor.issues.join(" ")).toContain("sponsor_as_sender");

    const sameSponsorPayTo = validateThreeAccountTopology({
      ownerAddress: a1,
      payerAddress: a2,
      sponsorAddress: a1,
      payToAddress: a1,
    });
    expect(sameSponsorPayTo.valid).toBe(false);
    expect(sameSponsorPayTo.issues.join(" ")).toContain("sponsor_as_recipient");

    const samePayerPayTo = validateThreeAccountTopology({
      ownerAddress: a1,
      payerAddress: a1,
      sponsorAddress: a2,
      payToAddress: a1,
    });
    expect(samePayerPayTo.valid).toBe(false);
    expect(samePayerPayTo.issues.join(" ")).toContain("sender_as_recipient");
  });

  it("rejects underfunded Testnet accounts below minimum CCD reserves", () => {
    const owner = makeTestnetFixtureAddress(83);
    const payer = makeTestnetFixtureAddress(84);
    const sponsor = makeTestnetFixtureAddress(85);

    const underfunded = validateThreeAccountTopology({
      ownerAddress: owner,
      payerAddress: payer,
      sponsorAddress: sponsor,
      ownerBalanceMicroCcd: 1_000_000n, // < 5 CCD
      payerBalanceMicroCcd: 500n, // < 10_000 microCCD
      sponsorBalanceMicroCcd: 500_000n, // < 2 CCD
      requiredPriceMicroCcd: 10_000n,
    });
    expect(underfunded.valid).toBe(false);
    expect(underfunded.issues).toHaveLength(3);
  });
});
