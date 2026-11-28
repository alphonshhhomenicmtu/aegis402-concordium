import {
  ContractName,
  EntrypointName,
  Parameter,
  serializeUpdateContractParameters,
} from "@concordium/web-sdk";

/**
 * Live Testnet CIS-8004 `<12802,0>` init name is `init_CIS-8004`.
 * Hosted MCP `build_register` returns receive name `CIS-8004.register`.
 */
export const CIS8004_REGISTER_CONTRACT_NAME = "CIS-8004";
export const CIS8004_REGISTER_ENTRYPOINT = "register";
export const CIS8004_REGISTER_RECEIVE_NAME = "CIS-8004.register";
/** Suggested energy returned by hosted MCP `build_register` on Testnet. */
export const CIS8004_REGISTER_ENERGY = 30_000;

/**
 * Public GitHub Pages agent-card URL. The card file must be hosted at this
 * path before a real mint. The script hashes whatever bytes it builds locally
 * and pins that digest on-chain.
 */
export const DEFAULT_PUBLIC_AGENT_CARD_URI =
  "https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json";

export interface Cis8ExternalReferenceInput {
  contractIndex: number;
  contractSubindex: number;
  namespace: string;
  keyType: string;
  publicKeyHex: string;
}

export interface Cis8004InitialMetadataInput {
  key: string;
  valueHex: string;
}

export interface Cis8004RegisterInput {
  /** MCP field `agent_uri`. Omitted or null becomes schema `None`. */
  agentUri?: string | null;
  /**
   * MCP field `metadata_hash_hex` (64 hex chars).
   * The contract schema field is `metadata_hash`: an optional 32-byte array, not a hex string.
   */
  metadataHashHex?: string | null;
  /** MCP `external_reference`. Omitted or null becomes schema `None`. */
  externalReference?: Cis8ExternalReferenceInput | null;
  /** MCP `initial_metadata`. Omitted becomes an empty list. `value_hex` is encoded as bytes. */
  initialMetadata?: Cis8004InitialMetadataInput[] | null;
}

export type SchemaOption<T> = { None: [] } | { Some: [T] };

export interface Cis8004RegisterParameterJson {
  agent_uri: SchemaOption<string>;
  metadata_hash: SchemaOption<number[]>;
  external_reference: SchemaOption<{
    contract_address: { index: number; subindex: number };
    kind: {
      Cis8: [{ namespace: string; key_type: string; public_key: number[] }];
    };
  }>;
  initial_metadata: Array<{ key: string; value: number[] }>;
}

export interface LiveDemoCli {
  dryRun: boolean;
  registerOnly: boolean;
}

export type LiveDemoBroadcastPlan = "none" | "register" | "register-and-settle";

export interface LiveWalletEnvPlan {
  mode: "bundle" | "files";
  bundlePath?: string;
  ownerPath?: string;
  payerPath?: string;
  sponsorPath?: string;
  agentUri: string;
}

const KNOWN_FLAGS = new Set(["--dry-run", "--register-only", "--single-tx"]);

export function hexToByteList(hex: string, label: string): number[] {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`${label} must be even-length hexadecimal`);
  }
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(Number.parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

export function metadataHashHexToBytes(hex: string): number[] {
  const bytes = hexToByteList(hex, "metadata_hash_hex");
  if (bytes.length !== 32) {
    throw new Error(
      "metadata_hash_hex must be 32 bytes (64 hex characters). The contract field metadata_hash is a byte array.",
    );
  }
  return bytes;
}

function optionOrNone<T>(value: T | null | undefined): SchemaOption<T> {
  if (value === undefined || value === null) return { None: [] };
  return { Some: [value] };
}

/** JSON shape accepted by `serializeUpdateContractParameters` for the live module schema. */
export function buildCis8004RegisterParameterJson(
  input: Cis8004RegisterInput,
): Cis8004RegisterParameterJson {
  const external: Cis8004RegisterParameterJson["external_reference"] extends
    | { Some: [infer T] }
    | { None: [] }
    ? T | null
    : never = input.externalReference
    ? {
        contract_address: {
          index: input.externalReference.contractIndex,
          subindex: input.externalReference.contractSubindex,
        },
        kind: {
          Cis8: [
            {
              namespace: input.externalReference.namespace,
              key_type: input.externalReference.keyType,
              public_key: hexToByteList(input.externalReference.publicKeyHex, "public_key_hex"),
            },
          ],
        },
      }
    : null;

  return {
    agent_uri: optionOrNone(input.agentUri ?? null),
    metadata_hash: optionOrNone(
      input.metadataHashHex ? metadataHashHexToBytes(input.metadataHashHex) : null,
    ),
    external_reference: optionOrNone(external),
    initial_metadata: (input.initialMetadata ?? []).map((row) => ({
      key: row.key,
      value: hexToByteList(row.valueHex, `initial_metadata[${row.key}].value_hex`),
    })),
  };
}

export function serializeCis8004RegisterParameter(
  moduleSchema: ArrayBuffer | Uint8Array,
  parameter: Cis8004RegisterParameterJson,
): string {
  const schemaBuffer: ArrayBuffer =
    moduleSchema instanceof ArrayBuffer
      ? moduleSchema
      : Uint8Array.from(moduleSchema).buffer;
  const serialized = serializeUpdateContractParameters(
    ContractName.fromString(CIS8004_REGISTER_CONTRACT_NAME),
    EntrypointName.fromString(CIS8004_REGISTER_ENTRYPOINT),
    parameter,
    schemaBuffer,
    undefined,
    true,
  );
  return Parameter.toHexString(serialized);
}

export function contractNameFromInstanceInit(initName: string): string {
  const contractName = initName.replace(/^init_/, "");
  if (contractName !== CIS8004_REGISTER_CONTRACT_NAME) {
    throw new Error(
      `Live CIS-8004 instance name is ${initName}. Expected init_${CIS8004_REGISTER_CONTRACT_NAME}.`,
    );
  }
  return contractName;
}

/** `getEmbeddedSchema` returns `{ type, buffer }`, not a bare ArrayBuffer. */
export function embeddedSchemaBytes(
  raw: { buffer?: ArrayBuffer } | ArrayBuffer | Uint8Array | undefined,
): Uint8Array {
  if (!raw) {
    throw new Error("CIS-8004 module returned no embedded schema");
  }
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
  if (raw instanceof Uint8Array) return raw;
  if (raw.buffer instanceof ArrayBuffer) return new Uint8Array(raw.buffer);
  throw new Error("Unrecognized CIS-8004 embedded schema object");
}

export function resolveAgentCardUri(env: Record<string, string | undefined>): string {
  const configured = env.AEGIS_AGENT_URI?.trim();
  return configured && configured.length > 0 ? configured : DEFAULT_PUBLIC_AGENT_CARD_URI;
}

export function buildLiveAgentCardText(agentUri: string): string {
  return JSON.stringify(
    {
      name: "Aegis402 Live Testnet Agent",
      description: "Concordium Trusted Agents Hackathon live CIS-8004 + CIS-8 + x402 agent",
      url: agentUri,
      version: "1.0.0",
      x402Support: true,
      active: true,
    },
    null,
    2,
  );
}

/**
 * Three distinct wallet paths, or one bundle that contains owner, payer, and sponsor.
 * Owner never falls back to the payer. `CONCORDIUM_WALLET_JSON_PATH` alone is rejected.
 */
export function resolveLiveWalletEnv(env: Record<string, string | undefined>): LiveWalletEnvPlan {
  const agentUri = resolveAgentCardUri(env);
  const bundlePath = env.CONCORDIUM_ACCOUNTS_BUNDLE_PATH?.trim();
  if (bundlePath) {
    return { mode: "bundle", bundlePath, agentUri };
  }

  const ownerPath = env.CONCORDIUM_OWNER_WALLET_JSON_PATH?.trim() ?? "";
  const payerPath = env.CONCORDIUM_PAYER_WALLET_JSON_PATH?.trim() ?? "";
  const sponsorPath = env.CONCORDIUM_SPONSOR_WALLET_JSON_PATH?.trim() ?? "";
  const missing: string[] = [];
  if (!ownerPath) missing.push("CONCORDIUM_OWNER_WALLET_JSON_PATH");
  if (!payerPath) missing.push("CONCORDIUM_PAYER_WALLET_JSON_PATH");
  if (!sponsorPath) missing.push("CONCORDIUM_SPONSOR_WALLET_JSON_PATH");
  if (missing.length > 0) {
    const legacy = env.CONCORDIUM_WALLET_JSON_PATH?.trim()
      ? " CONCORDIUM_WALLET_JSON_PATH is not accepted. Owner, payer, and sponsor must be three explicit export paths, and owner must not default to the payer."
      : " Owner must not default to the payer.";
    throw new Error(`Missing ${missing.join(", ")}.${legacy}`);
  }
  return { mode: "files", ownerPath, payerPath, sponsorPath, agentUri };
}

export function parseLiveDemoArgv(argv: readonly string[]): LiveDemoCli {
  for (const arg of argv) {
    if (arg.startsWith("-") && !KNOWN_FLAGS.has(arg)) {
      throw new Error(
        `Unknown flag ${arg}. Use --dry-run, --register-only, or --single-tx. An unknown flag is refused so it cannot fall through into a broadcast.`,
      );
    }
  }
  return {
    dryRun: argv.includes("--dry-run"),
    registerOnly: argv.includes("--register-only") || argv.includes("--single-tx"),
  };
}

export function liveDemoBroadcastPlan(cli: LiveDemoCli): LiveDemoBroadcastPlan {
  if (cli.dryRun) return "none";
  if (cli.registerOnly) return "register";
  return "register-and-settle";
}

export function assertLiveDemoFlags(
  cli: LiveDemoCli,
  env: Record<string, string | undefined>,
): void {
  if (!cli.dryRun && cli.registerOnly && env.AEGIS_SKIP_MINT === "1") {
    throw new Error(
      "--register-only/--single-tx cannot be combined with AEGIS_SKIP_MINT=1, because that would send zero transactions.",
    );
  }
}
