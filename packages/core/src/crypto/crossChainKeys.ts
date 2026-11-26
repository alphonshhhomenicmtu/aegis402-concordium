import crypto from "node:crypto";
import { hashMessage, recoverPublicKey, verifyMessage, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { Cis8KeyBindingProof } from "../types.js";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function encodeBase58(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  let value = BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
  let out = "";
  while (value > 0n) {
    const mod = Number(value % 58n);
    out = BASE58_ALPHABET[mod]! + out;
    value /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) out = "1" + out;
    else break;
  }
  return out;
}

export function decodeBase58(encoded: string): Uint8Array {
  if (!encoded) return new Uint8Array();
  let value = 0n;
  for (const ch of encoded) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid Base58 character '${ch}'`);
    value = value * 58n + BigInt(idx);
  }
  const hex = value === 0n ? "" : value.toString(16);
  const paddedHex = hex.length % 2 === 1 ? `0${hex}` : hex;
  const body = paddedHex ? Buffer.from(paddedHex, "hex") : Buffer.alloc(0);
  let leadingZeros = 0;
  for (const ch of encoded) {
    if (ch === "1") leadingZeros += 1;
    else break;
  }
  return Uint8Array.from(Buffer.concat([Buffer.alloc(leadingZeros), body]));
}

export function strip0x(hex: string): string {
  return hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
}

export interface EphemeralEvmIdentity {
  chain: "evm";
  address: `0x${string}`;
  privateKeyHex: Hex;
  publicKeyUncompressedHex: string; // 65 bytes without 0x (secp256k1-uncompressed)
}

export interface EphemeralSolanaIdentity {
  chain: "solana";
  address: string; // Base58 32-byte Ed25519 pubkey
  publicKeyHex: string; // 32 bytes hex without 0x
  privateKeyPem: string;
}

export function createEvmAgentIdentity(privateKeyHex?: Hex): EphemeralEvmIdentity {
  const pk = privateKeyHex ?? generatePrivateKey();
  const account = privateKeyToAccount(pk);
  return {
    chain: "evm",
    address: account.address,
    privateKeyHex: pk,
    publicKeyUncompressedHex: strip0x(account.publicKey).toLowerCase(),
  };
}

export function createSolanaAgentIdentity(seed32?: Uint8Array): EphemeralSolanaIdentity {
  let keyPair: { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject };
  if (seed32) {
    if (seed32.length !== 32) {
      throw new Error(`Expected 32-byte Ed25519 seed, got ${seed32.length}`);
    }
    // Wrap 32-byte seed into PKCS#8 DER prefix for Ed25519
    const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
    const privateKey = crypto.createPrivateKey({
      key: Buffer.concat([pkcs8Prefix, Buffer.from(seed32)]),
      format: "der",
      type: "pkcs8",
    });
    const publicKey = crypto.createPublicKey(privateKey);
    keyPair = { publicKey, privateKey };
  } else {
    keyPair = crypto.generateKeyPairSync("ed25519");
  }

  const spki = keyPair.publicKey.export({ format: "der", type: "spki" });
  const rawPub32 = Uint8Array.from(spki.subarray(-32));
  return {
    chain: "solana",
    address: encodeBase58(rawPub32),
    publicKeyHex: Buffer.from(rawPub32).toString("hex"),
    privateKeyPem: keyPair.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
  };
}

/**
 * Signs CIS-8 canonical bytes with an EVM secp256k1 key using `ethereum-personal-sign`.
 */
export async function signCis8WithEvmKey(params: {
  privateKeyHex: Hex;
  concordiumAccount: string;
  canonicalBytesHex: string;
  namespace?: string; // e.g., "eip155:1" or "eip155:8453"
}): Promise<Cis8KeyBindingProof> {
  const account = privateKeyToAccount(params.privateKeyHex);
  const rawHex = `0x${strip0x(params.canonicalBytesHex)}` as Hex;
  const sig = await account.signMessage({ message: { raw: rawHex } });
  const uncompressedPubHex = strip0x(account.publicKey).toLowerCase();

  return {
    chain: "evm",
    address: account.address,
    concordiumAccount: params.concordiumAccount,
    externalKey: {
      namespace: params.namespace ?? "eip155:1",
      key_type: "secp256k1-uncompressed",
      public_key_hex: uncompressedPubHex,
    },
    proof: {
      scheme: "ethereum-personal-sign",
      signature_hex: strip0x(sig).toLowerCase(),
    },
    canonicalBytesHex: strip0x(params.canonicalBytesHex).toLowerCase(),
  };
}

/**
 * Signs CIS-8 canonical bytes directly with a Solana Ed25519 key (`solana-ed25519`).
 */
export function signCis8WithSolanaKey(params: {
  identity: EphemeralSolanaIdentity;
  concordiumAccount: string;
  canonicalBytesHex: string;
  namespace?: string; // e.g. "solana:mainnet"
}): Cis8KeyBindingProof {
  const rawBytes = Buffer.from(strip0x(params.canonicalBytesHex), "hex");
  const privKey = crypto.createPrivateKey(params.identity.privateKeyPem);
  const signature = crypto.sign(null, rawBytes, privKey);

  return {
    chain: "solana",
    address: params.identity.address,
    concordiumAccount: params.concordiumAccount,
    externalKey: {
      namespace: params.namespace ?? "solana:mainnet",
      key_type: "ed25519",
      public_key_hex: params.identity.publicKeyHex.toLowerCase(),
    },
    proof: {
      scheme: "solana-ed25519",
      signature_hex: signature.toString("hex"),
    },
    canonicalBytesHex: strip0x(params.canonicalBytesHex).toLowerCase(),
  };
}

/**
 * Independently verifies a CIS-8 external key binding signature locally before/after on-chain submission.
 */
export async function verifyCis8ProofLocally(proof: Cis8KeyBindingProof): Promise<boolean> {
  try {
    const cleanCanon = strip0x(proof.canonicalBytesHex);
    const cleanSig = strip0x(proof.proof.signature_hex);
    if (!/^[0-9a-f]+$/i.test(cleanCanon) || !/^[0-9a-f]+$/i.test(cleanSig)) {
      return false;
    }

    if (proof.proof.scheme === "ethereum-personal-sign") {
      const msgHash = hashMessage({ raw: `0x${cleanCanon}` as Hex });
      const recoveredPub = await recoverPublicKey({
        hash: msgHash,
        signature: `0x${cleanSig}` as Hex,
      });
      const verified = await verifyMessage({
        address: proof.address as `0x${string}`,
        message: { raw: `0x${cleanCanon}` as Hex },
        signature: `0x${cleanSig}` as Hex,
      });
      if (!verified) return false;
      const cleanExpected = strip0x(proof.externalKey.public_key_hex).toLowerCase();
      if (proof.externalKey.key_type === "secp256k1-uncompressed") {
        return strip0x(recoveredPub).toLowerCase() === cleanExpected;
      }
      return true;
    }

    if (proof.proof.scheme === "solana-ed25519") {
      const pubBytes = Buffer.from(strip0x(proof.externalKey.public_key_hex), "hex");
      if (pubBytes.length !== 32) return false;
      const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
      const pubKeyObj = crypto.createPublicKey({
        key: Buffer.concat([spkiPrefix, pubBytes]),
        format: "der",
        type: "spki",
      });
      return crypto.verify(
        null,
        Buffer.from(cleanCanon, "hex"),
        pubKeyObj,
        Buffer.from(cleanSig, "hex"),
      );
    }

    return false;
  } catch {
    return false;
  }
}

/**
 * Deterministic fallback canonical-bytes serializer matching Concordium CIS-8 test fixtures when offline.
 */
export function buildLocalCis8CanonicalBytesHex(params: {
  concordiumAccount: string;
  namespace: string;
  keyType: string;
  publicKeyHex: string;
}): string {
  const payload = `CIS8_REGISTER|${params.concordiumAccount}|${params.namespace}|${params.keyType}|${strip0x(params.publicKeyHex).toLowerCase()}`;
  return Buffer.from(payload, "utf8").toString("hex");
}
