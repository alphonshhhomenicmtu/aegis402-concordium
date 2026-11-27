import { describe, expect, it } from "vitest";
import { serializeUpdateContractParameters, ContractName, EntrypointName } from "@concordium/web-sdk";
import {
  assertLiveDemoFlags,
  buildCis8004RegisterParameterJson,
  CIS8004_REGISTER_CONTRACT_NAME,
  CIS8004_REGISTER_ENTRYPOINT,
  DEFAULT_PUBLIC_AGENT_CARD_URI,
  liveDemoBroadcastPlan,
  parseLiveDemoArgv,
  resolveAgentCardUri,
  resolveLiveWalletEnv,
  serializeCis8004RegisterParameter,
} from "@aegis402/core";
import { cis8004TestnetSchemaBytes } from "../packages/core/src/registry/cis8004TestnetSchema.ts";

/** Unsigned parameter_hex from hosted MCP build_register on Testnet, 2026-11-28. Not submitted. */
const PAGES_URI_AND_HASH_HEX =
  "015500000068747470733a2f2f616c70686f6e736868686f6d656e69636d74752e6769746875622e696f2f61656769733430322d636f6e636f726469756d2f2e77656c6c2d6b6e6f776e2f6167656e742d636172642e6a736f6e01abababababababababababababababababababababababababababababababab0000000000";

/** Second unsigned MCP vector: empty URI/hash, CIS-8 external reference, one metadata entry. */
const EXTERNAL_REF_HEX =
  "0000010132000000000000000000000000000000080000006569703135353a3116000000736563703235366b312d756e636f6d7072657373656441000000041111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111101000000040000006e6f7465020000006869";

describe("CIS-8004 live register parameter and wallet env", () => {
  const schema = cis8004TestnetSchemaBytes();

  it("serializes agent_uri + metadata_hash bytes to the hosted build_register hex", () => {
    const parameter = buildCis8004RegisterParameterJson({
      agentUri: DEFAULT_PUBLIC_AGENT_CARD_URI,
      metadataHashHex: "ab".repeat(32),
    });
    expect(parameter.agent_uri).toEqual({ Some: [DEFAULT_PUBLIC_AGENT_CARD_URI] });
    expect(parameter.metadata_hash).toEqual({ Some: [Array.from({ length: 32 }, () => 0xab)] });
    expect(parameter.external_reference).toEqual({ None: [] });
    expect(parameter.initial_metadata).toEqual([]);
    expect(serializeCis8004RegisterParameter(schema, parameter)).toBe(PAGES_URI_AND_HASH_HEX);
  });

  it("serializes optional external_reference and initial_metadata in the live schema shape", () => {
    const parameter = buildCis8004RegisterParameterJson({
      externalReference: {
        contractIndex: 12801,
        contractSubindex: 0,
        namespace: "eip155:1",
        keyType: "secp256k1-uncompressed",
        publicKeyHex: `04${"11".repeat(64)}`,
      },
      initialMetadata: [{ key: "note", valueHex: "6869" }],
    });
    expect(parameter.agent_uri).toEqual({ None: [] });
    expect(parameter.metadata_hash).toEqual({ None: [] });
    expect(parameter.external_reference).toEqual({
      Some: [
        {
          contract_address: { index: 12801, subindex: 0 },
          kind: {
            Cis8: [
              {
                namespace: "eip155:1",
                key_type: "secp256k1-uncompressed",
                public_key: [4, ...Array.from({ length: 64 }, () => 0x11)],
              },
            ],
          },
        },
      ],
    });
    expect(parameter.initial_metadata).toEqual([{ key: "note", value: [0x68, 0x69] }]);
    expect(serializeCis8004RegisterParameter(schema, parameter)).toBe(EXTERNAL_REF_HEX);
  });

  it("rejects the old metadata_hash hex-string parameter", () => {
    expect(() =>
      serializeUpdateContractParameters(
        ContractName.fromString(CIS8004_REGISTER_CONTRACT_NAME),
        EntrypointName.fromString(CIS8004_REGISTER_ENTRYPOINT),
        {
          agent_uri: DEFAULT_PUBLIC_AGENT_CARD_URI,
          metadata_hash: "ab".repeat(32),
        },
        schema,
        undefined,
        true,
      ),
    ).toThrow(/Enum/);
  });

  it("requires explicit owner, payer, and sponsor paths and defaults the Pages agent URI", () => {
    expect(resolveAgentCardUri({})).toBe(DEFAULT_PUBLIC_AGENT_CARD_URI);
    expect(DEFAULT_PUBLIC_AGENT_CARD_URI.startsWith("https://alphonshhhomenicmtu.github.io/")).toBe(
      true,
    );
    expect(DEFAULT_PUBLIC_AGENT_CARD_URI).not.toContain("127.0.0.1");

    expect(() =>
      resolveLiveWalletEnv({
        CONCORDIUM_WALLET_JSON_PATH: "/tmp/payer-only.export",
        CONCORDIUM_SPONSOR_WALLET_JSON_PATH: "/tmp/sponsor.export",
      }),
    ).toThrow(/must not default to the payer/);

    const plan = resolveLiveWalletEnv({
      CONCORDIUM_OWNER_WALLET_JSON_PATH: "/tmp/owner.export",
      CONCORDIUM_PAYER_WALLET_JSON_PATH: "/tmp/payer.export",
      CONCORDIUM_SPONSOR_WALLET_JSON_PATH: "/tmp/sponsor.export",
    });
    expect(plan).toEqual({
      mode: "files",
      ownerPath: "/tmp/owner.export",
      payerPath: "/tmp/payer.export",
      sponsorPath: "/tmp/sponsor.export",
      agentUri: DEFAULT_PUBLIC_AGENT_CARD_URI,
    });
    expect(plan.ownerPath).not.toBe(plan.payerPath);

    expect(
      resolveLiveWalletEnv({
        CONCORDIUM_ACCOUNTS_BUNDLE_PATH: "/tmp/three.json",
        AEGIS_AGENT_URI: "https://example.com/agent-card.json",
      }).mode,
    ).toBe("bundle");
  });

  it("parses dry-run and the one-transaction flags without broadcasting", () => {
    expect(parseLiveDemoArgv(["--dry-run"])).toEqual({ dryRun: true, registerOnly: false });
    expect(liveDemoBroadcastPlan(parseLiveDemoArgv(["--dry-run"]))).toBe("none");
    expect(liveDemoBroadcastPlan(parseLiveDemoArgv(["--register-only"]))).toBe("register");
    expect(liveDemoBroadcastPlan(parseLiveDemoArgv(["--single-tx"]))).toBe("register");
    expect(liveDemoBroadcastPlan(parseLiveDemoArgv(["--dry-run", "--single-tx"]))).toBe("none");
    expect(liveDemoBroadcastPlan(parseLiveDemoArgv([]))).toBe("register-and-settle");
    expect(() => parseLiveDemoArgv(["--send"])).toThrow(/Unknown flag/);
    expect(() =>
      assertLiveDemoFlags(parseLiveDemoArgv(["--register-only"]), { AEGIS_SKIP_MINT: "1" }),
    ).toThrow(/zero transactions/);
    expect(() =>
      assertLiveDemoFlags(parseLiveDemoArgv(["--dry-run", "--register-only"]), {
        AEGIS_SKIP_MINT: "1",
      }),
    ).not.toThrow();
  });
});
