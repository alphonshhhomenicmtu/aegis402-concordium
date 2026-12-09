import { describe, expect, it } from "vitest";
import {
  ConcordiumChainClient,
  ConcordiumRegistryClient,
  createEvmAgentIdentity,
  createSolanaAgentIdentity,
  DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE,
  signCis8WithEvmKey,
  signCis8WithSolanaKey,
  verifyCis8ProofLocally,
} from "@aegis402/core";

describe("Live Read-Only Concordium Testnet Integration (<12802,0> & <12801,0>)", () => {
  it("queries live Concordium Testnet gRPC node consensus + CIS-8004/CIS-8 instances and encodes CIS-2 badges", async () => {
    const chain = new ConcordiumChainClient("testnet");

    const encoded1517 = chain.encodeAgentTokenAddress(1517);
    expect(encoded1517).toBe("JyP9YMpZiLonUUpnUG9Xc");
    const decoded1517 = chain.decodeAgentTokenAddress(encoded1517);
    expect(decoded1517.contractIndex).toBe(12802);
    expect(decoded1517.contractSubindex).toBe(0);
    expect(decoded1517.tokenIdDecimal).toBe("1517");

    const encoded2042 = chain.encodeAgentTokenAddress(2042);
    expect(encoded2042).toBe(DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE);
    const decoded2042 = chain.decodeAgentTokenAddress(encoded2042);
    expect(decoded2042.tokenIdDecimal).toBe("2042");

    const snapshot = await chain.queryLiveChainSnapshot();
    expect(snapshot.network).toBe("testnet");
    expect(snapshot.grpcEndpoint).toBe("grpc.testnet.concordium.com:20000");
    expect(Number(snapshot.lastFinalizedBlockHeight)).toBeGreaterThan(50_000_000);
    expect(snapshot.cis8004Contract.index).toBe(12802);
    expect(snapshot.cis8004Contract.supportsCis8004).toBe(true);
    expect(snapshot.cis8004Contract.supportsCis2).toBe(true);
    expect(snapshot.cis8Contract.index).toBe(12801);
  });

  it("verifies a live Active Testnet CIS-8004 badge via hosted MCP and signs live CIS-8 canonical bytes with EVM + Solana keys", async () => {
    const registry = new ConcordiumRegistryClient({ defaultNetwork: "testnet" });

    const info = await registry.getContractInfo("testnet");
    expect(info.network).toBe("testnet");
    expect(info.cis8004_contract).toEqual({ index: 12802, subindex: 0 });
    expect(info.cis8_contract).toEqual({ index: 12801, subindex: 0 });

    // Discover & verify a currently reachable Active Testnet CIS-8004 badge (preferring public CIS-8-bound #2042)
    const report = await registry.discoverLiveValidBadge({
      network: "testnet",
      preferredTokenAddresses: [DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE],
      requireCis8: true,
    });
    expect(report.sourceMode).toBe("live-concordium-mcp");
    expect(report.status).toBe("Active");
    expect(report.badgeValid).toBe(true);
    expect(report.checks.hashMatchesOnChain).toBe(true);
    expect(report.checks.badgeWellFormed).toBe(true);
    expect(report.ownerAccount).toBeTruthy();

    // Fetch genuine live CIS-8 canonical bytes from hosted Testnet MCP and sign with fresh EVM & Solana keys (read-only off-chain proof test)
    const testAccount = report.ownerAccount!;
    const evm = createEvmAgentIdentity();
    const sol = createSolanaAgentIdentity();

    const evmCanon = await registry.buildCis8CanonicalBytes({
      concordiumAccount: testAccount,
      externalNamespace: "eip155:1",
      externalKeyType: "secp256k1-uncompressed",
      externalPublicKeyHex: evm.publicKeyUncompressedHex,
      proofScheme: "ethereum-personal-sign",
      network: "testnet",
    });
    expect(evmCanon.bytes_hex).toMatch(/^[0-9a-f]+$/i);
    const evmProof = await signCis8WithEvmKey({
      privateKeyHex: evm.privateKeyHex,
      concordiumAccount: testAccount,
      canonicalBytesHex: evmCanon.bytes_hex,
    });
    expect(await verifyCis8ProofLocally(evmProof)).toBe(true);

    const solCanon = await registry.buildCis8CanonicalBytes({
      concordiumAccount: testAccount,
      externalNamespace: "solana:mainnet",
      externalKeyType: "ed25519",
      externalPublicKeyHex: sol.publicKeyHex,
      proofScheme: "solana-ed25519",
      network: "testnet",
    });
    expect(solCanon.bytes_hex).toMatch(/^[0-9a-f]+$/i);
    const solProof = signCis8WithSolanaKey({
      identity: sol,
      concordiumAccount: testAccount,
      canonicalBytesHex: solCanon.bytes_hex,
    });
    expect(await verifyCis8ProofLocally(solProof)).toBe(true);
  });

  it("fails closed honestly when an on-chain Active Testnet badge has an unreachable off-chain Agent Card", async () => {
    const registry = new ConcordiumRegistryClient({ defaultNetwork: "testnet" });
    const report = await registry.verifyAgentBadge({
      tokenAddress: "JyP9YMpZiLonUUpnUG9Xc",
      network: "testnet",
    });
    expect(report.sourceMode).toBe("live-concordium-mcp");
    expect(report.checks.onChainAgentFound).toBe(true);
    expect(report.status).toBe("Active");
    expect(report.externalReference?.kind).toBe("Cis8");
    // Fail-closed invariant: badgeValid can be true ONLY when cardFetched && hashMatchesOnChain && badgeWellFormed
    if (!report.checks.cardFetched) {
      expect(report.badgeValid).toBe(false);
      expect(report.issues.length).toBeGreaterThan(0);
    } else {
      expect(report.badgeValid).toBe(
        report.checks.hashMatchesOnChain && report.checks.badgeWellFormed && report.issues.length === 0,
      );
    }
  });
});
