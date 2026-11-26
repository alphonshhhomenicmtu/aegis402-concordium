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

export const CONCORDIUM_BADGE_EXTENSION_URI =
  "https://docs.concordium.com/a2a-extensions/concordium-badge/v1";
export const ERC8004_REGISTRATION_TYPE =
  "https://eips.ethereum.org/EIPS/eip-8004#registration-v1";
export const EU_AI_ACT_ARTICLE_REF = "Regulation (EU) 2024/1689 Art. 12";
