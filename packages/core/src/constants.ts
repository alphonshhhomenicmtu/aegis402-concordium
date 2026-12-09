export type ConcordiumNetworkId = "testnet" | "mainnet" | "devnet";

export interface ConcordiumNetworkConfig {
  network: ConcordiumNetworkId;
  name: string;
  caip2: string;
  genesisHashPrefix: string;
  grpcHost: string;
  grpcPort: number;
  grpcUseTls: boolean;
  cis8004Contract: { index: number; subindex: number };
  cis8Contract: { index: number; subindex: number };
  explorerBaseUrl: string;
}

export const CONCORDIUM_NETWORKS: Record<ConcordiumNetworkId, ConcordiumNetworkConfig> = {
  testnet: {
    network: "testnet",
    name: "Concordium TestNet",
    caip2: "ccd:4221332d34e1694168c2a0c0b3fd0f27",
    genesisHashPrefix: "4221332d34e1694168c2a0c0b3fd0f27",
    grpcHost: "grpc.testnet.concordium.com",
    grpcPort: 20000,
    grpcUseTls: true,
    cis8004Contract: { index: 12802, subindex: 0 },
    cis8Contract: { index: 12801, subindex: 0 },
    explorerBaseUrl: "https://ccdexplorer.io/testnet",
  },
  mainnet: {
    network: "mainnet",
    name: "Concordium Mainnet",
    caip2: "ccd:9dd9ca4d19e9393877d2c44b70f89acb",
    genesisHashPrefix: "9dd9ca4d19e9393877d2c44b70f89acb",
    grpcHost: "grpc.mainnet.concordium.software",
    grpcPort: 20000,
    grpcUseTls: true,
    cis8004Contract: { index: 10082, subindex: 0 },
    cis8Contract: { index: 10081, subindex: 0 },
    explorerBaseUrl: "https://ccdexplorer.io/mainnet",
  },
  devnet: {
    network: "devnet",
    name: "Concordium DevNet P-11",
    caip2: "ccd:devnet-p11",
    genesisHashPrefix: "devnet",
    grpcHost: "grpc.devnet-p11-1.concordium.com",
    grpcPort: 20000,
    grpcUseTls: true,
    cis8004Contract: { index: 32, subindex: 0 },
    cis8Contract: { index: 31, subindex: 0 },
    explorerBaseUrl: "https://devnet-p11-1.ccdscan.io",
  },
};

export const HOSTED_REGISTRY_MCP_URL = "https://agent-registry-mcp.concordium.com/mcp";
export const HOSTED_REGISTRY_REST_URL = "https://agent-registry-mcp.concordium.com";
export const HOSTED_REGISTRY_INDEXER_URL = "https://agent-registry-indexer.concordium.com";

/**
 * Public Concordium Testnet CIS-8004 registry sample badge (#2042, CIS-8 eip155:84532 bound)
 * used for read-only live verification checks. This token is owned by a public Testnet
 * participant and is NOT an Aegis402-controlled registration.
 */
export const DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE = "JyP9Yc4Kb442egVza5atw";

/** Official CCDExplorer URLs for live Concordium Testnet registry contracts (HTTP 200). */
export const CONCORDIUM_TESTNET_EXPLORER_CONTRACTS = {
  cis8004: "https://ccdexplorer.io/testnet/contract/12802/0",
  cis8: "https://ccdexplorer.io/testnet/contract/12801/0",
} as const;

export const CONCORDIUM_BADGE_EXTENSION_URI =
  "https://docs.concordium.com/a2a-extensions/concordium-badge/v1";
export const ERC8004_REGISTRATION_TYPE =
  "https://eips.ethereum.org/EIPS/eip-8004#registration-v1";
export const EU_AI_ACT_ARTICLE_REF = "Regulation (EU) 2024/1689 Art. 12";

/**
 * Unified request-scoped expiry and replay-protection windows.
 *
 * - All three interactive request lifetimes (x402 payment window, AEGIS402_INTENT v1 lifetime,
 *   and ZKP Verify & Access challenge TTL) are reconciled to 120 seconds, strictly inside the
 *   `@x402/concordium` Rule 7 SDK ceiling (`MAX_EXPIRY_OFFSET_SECONDS = 600` s).
 * - Payment replay entries (`ERR_REPLAY`) are retained for 900 seconds (15 minutes), strictly
 *   exceeding both the 120 s gateway window and the 600 s SDK ceiling so a settled `(sender, nonce)`
 *   can never expire from replay protection while its Concordium transaction remains valid.
 */
export const AEGIS_PAYMENT_WINDOW_SECONDS = 120;
export const AEGIS_INTENT_MAX_LIFETIME_SECONDS = 120;
export const AEGIS_INTENT_CLOCK_SKEW_SECONDS = 30;
export const AEGIS_ZKP_CHALLENGE_TTL_MS = 120_000;
export const AEGIS_REPLAY_CACHE_TTL_MS = 15 * 60_000;
