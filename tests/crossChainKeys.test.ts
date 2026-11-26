import { describe, expect, it } from "vitest";
import {
  buildLocalCis8CanonicalBytesHex,
  createEvmAgentIdentity,
  createSolanaAgentIdentity,
  makeTestnetFixtureAddress,
  signCis8WithEvmKey,
  signCis8WithSolanaKey,
  verifyCis8ProofLocally,
} from "@aegis402/core";

describe("Cross-Chain CIS-8 Key Binding Cryptography (EVM + Solana)", () => {
  it("signs and verifies EVM secp256k1 (ethereum-personal-sign) proofs and rejects tampered bytes", async () => {
    const owner = makeTestnetFixtureAddress(5);
    const evm = createEvmAgentIdentity();
    const canon = buildLocalCis8CanonicalBytesHex({
      concordiumAccount: owner,
      namespace: "eip155:1",
      keyType: "secp256k1-uncompressed",
      publicKeyHex: evm.publicKeyUncompressedHex,
    });

    const proof = await signCis8WithEvmKey({
      privateKeyHex: evm.privateKeyHex,
      concordiumAccount: owner,
      canonicalBytesHex: canon,
    });

    expect(proof.externalKey.namespace).toBe("eip155:1");
    expect(proof.externalKey.key_type).toBe("secp256k1-uncompressed");
    expect(proof.externalKey.public_key_hex.length).toBe(130); // 65 bytes uncompressed
    expect(proof.proof.scheme).toBe("ethereum-personal-sign");
    expect(await verifyCis8ProofLocally(proof)).toBe(true);

    // Tampering canonical bytes or mismatched key fails verification
    expect(
      await verifyCis8ProofLocally({
        ...proof,
        canonicalBytesHex: `${canon.slice(0, -2)}00`,
      }),
    ).toBe(false);

    const otherEvm = createEvmAgentIdentity();
    expect(
      await verifyCis8ProofLocally({
        ...proof,
        externalKey: {
          ...proof.externalKey,
          public_key_hex: otherEvm.publicKeyUncompressedHex,
        },
      }),
    ).toBe(false);
  });

  it("signs and verifies Solana Ed25519 (solana-ed25519) proofs and rejects forged signatures", async () => {
    const owner = makeTestnetFixtureAddress(9);
    const sol = createSolanaAgentIdentity();
    const canon = buildLocalCis8CanonicalBytesHex({
      concordiumAccount: owner,
      namespace: "solana:mainnet",
      keyType: "ed25519",
      publicKeyHex: sol.publicKeyHex,
    });

    const proof = signCis8WithSolanaKey({
      identity: sol,
      concordiumAccount: owner,
      canonicalBytesHex: canon,
    });

    expect(proof.externalKey.namespace).toBe("solana:mainnet");
    expect(proof.externalKey.key_type).toBe("ed25519");
    expect(proof.externalKey.public_key_hex.length).toBe(64); // 32 bytes Ed25519
    expect(proof.proof.scheme).toBe("solana-ed25519");
    expect(await verifyCis8ProofLocally(proof)).toBe(true);

    // Flipping a nibble in signature_hex must fail
    const flippedLast = proof.proof.signature_hex.endsWith("0") ? "1" : "0";
    expect(
      await verifyCis8ProofLocally({
        ...proof,
        proof: {
          ...proof.proof,
          signature_hex: `${proof.proof.signature_hex.slice(0, -1)}${flippedLast}`,
        },
      }),
    ).toBe(false);
  });
});
