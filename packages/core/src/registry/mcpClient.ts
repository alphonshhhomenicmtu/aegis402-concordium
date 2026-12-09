import crypto from "node:crypto";
import {
  CONCORDIUM_BADGE_EXTENSION_URI,
  CONCORDIUM_NETWORKS,
  HOSTED_REGISTRY_INDEXER_URL,
  HOSTED_REGISTRY_MCP_URL,
  HOSTED_REGISTRY_REST_URL,
  type ConcordiumNetworkId,
} from "../constants.js";
import type { BadgeCheckIssue, BadgeVerificationReport } from "../types.js";

export interface McpClientOptions {
  mcpUrl?: string;
  restUrl?: string;
  indexerUrl?: string;
  defaultNetwork?: ConcordiumNetworkId;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export interface RawAgentRecord {
  network: ConcordiumNetworkId;
  token_address: string;
  token_id: string;
  token_id_u64?: number;
  owner_account: string;
  agent_uri: string | null;
  metadata_hash_hex: string | null;
  external_reference: {
    contract_address?: { index: number; subindex: number };
    kind: string;
    key?: {
      namespace: string;
      key_type: string;
      public_key_hex: string;
    };
  } | null;
  agent_wallet: string | null;
  status: string;
  registered_at?: string;
}

export class ConcordiumRegistryClient {
  private readonly mcpUrl: string;
  private readonly restUrl: string;
  private readonly indexerUrl: string;
  private readonly defaultNetwork: ConcordiumNetworkId;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  private rpcId = 1;

  constructor(opts: McpClientOptions = {}) {
    this.mcpUrl = opts.mcpUrl ?? HOSTED_REGISTRY_MCP_URL;
    this.restUrl = opts.restUrl ?? HOSTED_REGISTRY_REST_URL;
    this.indexerUrl = opts.indexerUrl ?? HOSTED_REGISTRY_INDEXER_URL;
    // Hosted MCP server defaults to devnet unless network is passed explicitly.
    this.defaultNetwork = opts.defaultNetwork ?? "testnet";
    this.fetchFn = opts.fetchFn ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
  }

  private async fetchWithTimeout(url: string, init?: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.fetchFn(url, {
        ...init,
        signal: controller.signal,
        headers: {
          "user-agent": "Aegis402-Gateway/0.1",
          ...(init?.headers ?? {}),
        },
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async callMcpTool<T = unknown>(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<T> {
    const network = (args.network as ConcordiumNetworkId | undefined) ?? this.defaultNetwork;
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: this.rpcId++,
      method: "tools/call",
      params: {
        name: toolName,
        arguments: {
          ...args,
          network,
        },
      },
    });
    const res = await this.fetchWithTimeout(this.mcpUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body,
    });
    if (!res.ok) {
      throw new Error(`MCP HTTP ${res.status} calling ${toolName}`);
    }
    const payload = (await res.json()) as {
      result?: { isError?: boolean; content?: Array<{ text?: string }> };
      error?: { message?: string };
    };
    if (payload.error) {
      throw new Error(`MCP JSON-RPC error (${toolName}): ${payload.error.message ?? "unknown"}`);
    }
    const text = payload.result?.content?.[0]?.text;
    if (text === undefined) {
      throw new Error(`MCP tool ${toolName} returned empty content`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`MCP tool ${toolName} non-JSON response: ${text.slice(0, 200)}`);
    }
    if (payload.result?.isError) {
      throw new Error(`MCP tool ${toolName} error: ${text}`);
    }
    return parsed as T;
  }

  async getContractInfo(network: ConcordiumNetworkId = this.defaultNetwork): Promise<{
    network: ConcordiumNetworkId;
    cis8004_contract: { index: number; subindex: number };
    cis8_contract: { index: number; subindex: number };
    supported_standards: string[];
    explorer_base: string;
  }> {
    return this.callMcpTool("contract_info", { network });
  }

  async getAgentByTokenId(
    tokenId: string | number,
    network: ConcordiumNetworkId = this.defaultNetwork,
  ): Promise<RawAgentRecord | null> {
    return this.callMcpTool<RawAgentRecord | null>("agent_of", {
      token_id: tokenId,
      network,
    });
  }

  async getAgentByTokenAddress(
    tokenAddress: string,
    network: ConcordiumNetworkId = this.defaultNetwork,
  ): Promise<RawAgentRecord | null> {
    return this.callMcpTool<RawAgentRecord | null>("agent_by_token_address", {
      token_address: tokenAddress,
      network,
    });
  }

  async ownerOfKey(params: {
    namespace: string;
    keyType: string;
    publicKeyHex: string;
    network?: ConcordiumNetworkId;
  }): Promise<unknown> {
    return this.callMcpTool("owner_of_key", {
      namespace: params.namespace,
      key_type: params.keyType,
      public_key_hex: params.publicKeyHex,
      network: params.network ?? this.defaultNetwork,
    });
  }

  async buildCis8CanonicalBytes(params: {
    concordiumAccount: string;
    externalNamespace: string;
    externalKeyType: string;
    externalPublicKeyHex: string;
    proofScheme: string;
    network?: ConcordiumNetworkId;
  }): Promise<{
    bytes_hex: string;
    network: ConcordiumNetworkId;
  }> {
    return this.callMcpTool("build_cis8_canonical_bytes", {
      concordium_account: params.concordiumAccount,
      external_namespace: params.externalNamespace,
      external_key_namespace: params.externalNamespace,
      external_key_type: params.externalKeyType,
      external_public_key_hex: params.externalPublicKeyHex,
      proof_scheme: params.proofScheme,
      network: params.network ?? this.defaultNetwork,
    });
  }

  async checkBadgeHostedRest(
    tokenAddressOrAccount: string,
    network: ConcordiumNetworkId = this.defaultNetwork,
  ): Promise<Record<string, unknown>> {
    const url = `${this.restUrl}/v1/check-badge/${encodeURIComponent(tokenAddressOrAccount)}?network=${encodeURIComponent(network)}`;
    const res = await this.fetchWithTimeout(url);
    if (!res.ok) {
      throw new Error(`REST check-badge failed (${res.status})`);
    }
    return (await res.json()) as Record<string, unknown>;
  }

  async getIndexerStatus(): Promise<Record<string, unknown>> {
    const res = await this.fetchWithTimeout(`${this.indexerUrl}/status`);
    if (!res.ok) {
      throw new Error(`Indexer /status HTTP ${res.status}`);
    }
    return (await res.json()) as Record<string, unknown>;
  }

  async listIndexedAgents(
    network: ConcordiumNetworkId = this.defaultNetwork,
    limit = 10,
    offset = 0,
  ): Promise<{ network: string; count: number; total: number; agents: Array<Record<string, unknown>> }> {
    const res = await this.fetchWithTimeout(
      `${this.indexerUrl}/agents?network=${encodeURIComponent(network)}&limit=${limit}&offset=${offset}`,
    );
    if (!res.ok) {
      throw new Error(`Indexer /agents HTTP ${res.status}`);
    }
    return (await res.json()) as {
      network: string;
      count: number;
      total: number;
      agents: Array<Record<string, unknown>>;
    };
  }

  /**
   * Discovers and verifies a currently live, Active CIS-8004 agent badge on the target
   * Concordium network whose off-chain Agent Card returns HTTP 200 and matches on-chain
   * SHA-256 `metadata_hash`. Checks `preferredTokenAddresses` first, then falls back to
   * recent indexed agents so read-only live integration checks never flake if a single
   * third-party participant removes their off-chain Agent Card URL.
   */
  async discoverLiveValidBadge(opts?: {
    network?: ConcordiumNetworkId;
    preferredTokenAddresses?: readonly string[];
    requireCis8?: boolean;
    maxCandidates?: number;
  }): Promise<BadgeVerificationReport> {
    const network = opts?.network ?? this.defaultNetwork;
    const requireCis8 = opts?.requireCis8 ?? false;
    const maxCandidates = Math.max(1, opts?.maxCandidates ?? 20);
    const seen = new Set<string>();

    for (const addr of opts?.preferredTokenAddresses ?? []) {
      if (!addr || seen.has(addr)) continue;
      seen.add(addr);
      try {
        const rep = await this.verifyAgentBadge({ tokenAddress: addr, network });
        if (rep.badgeValid && (!requireCis8 || rep.externalReference?.kind === "Cis8")) {
          return rep;
        }
      } catch {
        // Continue to next candidate
      }
    }

    const indexProbe = await this.listIndexedAgents(network, 1, 0);
    const startId = Math.max(0, indexProbe.total - 1);
    const endId = Math.max(0, startId - maxCandidates + 1);
    let fallbackValidWithoutCis8: BadgeVerificationReport | null = null;

    for (let id = startId; id >= endId; id -= 1) {
      let raw: RawAgentRecord | null = null;
      try {
        raw = await this.getAgentByTokenId(id, network);
      } catch {
        continue;
      }
      if (!raw || raw.status !== "Active" || !raw.token_address || seen.has(raw.token_address)) {
        continue;
      }
      seen.add(raw.token_address);
      try {
        const rep = await this.verifyAgentBadge({ tokenAddress: raw.token_address, network });
        if (rep.badgeValid) {
          if (!requireCis8 || rep.externalReference?.kind === "Cis8") {
            return rep;
          }
          if (!fallbackValidWithoutCis8) {
            fallbackValidWithoutCis8 = rep;
          }
        }
      } catch {
        // Continue scanning
      }
    }

    if (fallbackValidWithoutCis8) {
      return fallbackValidWithoutCis8;
    }
    throw new Error(
      `No live Active CIS-8004 badge with reachable matching Agent Card found across ${seen.size} candidates on ${network}.`,
    );
  }

  /**
   * Performs an independent, fail-closed verification of a CIS-8004 agent badge:
   * resolves on-chain state (via MCP / custom resolver), fetches off-chain Agent Card,
   * validates SHA-256 == metadata_hash_hex, and validates the normative A2A badge block.
   */
  async verifyAgentBadge(params: {
    tokenAddress: string;
    network?: ConcordiumNetworkId;
    customRecord?: RawAgentRecord | null;
    customCardRawText?: string | null;
    expectedCis8Key?: { namespace: string; publicKeyHex: string };
  }): Promise<BadgeVerificationReport> {
    const network = params.network ?? this.defaultNetwork;
    const netCfg = CONCORDIUM_NETWORKS[network];
    const now = new Date().toISOString();
    const issues: BadgeCheckIssue[] = [];

    const sourceMode: BadgeVerificationReport["sourceMode"] =
      params.customRecord !== undefined ? "custom-fixture" : "live-concordium-mcp";

    const record =
      params.customRecord !== undefined
        ? params.customRecord
        : await this.getAgentByTokenAddress(params.tokenAddress, network);

    if (!record) {
      issues.push({
        severity: "error",
        field: "token_address",
        message: `Agent token ${params.tokenAddress} not found on Concordium ${network}`,
      });
      return {
        network,
        tokenAddress: params.tokenAddress,
        status: "NotFound",
        badgeValid: false,
        checks: {
          onChainAgentFound: false,
          statusActive: false,
          hasAgentUri: false,
          cardFetched: false,
          hashMatchesOnChain: false,
          badgePresent: false,
          badgeWellFormed: false,
        },
        issues,
        sourceMode,
        checkedAtUtc: now,
      };
    }

    const statusActive = record.status === "Active";
    if (!statusActive) {
      issues.push({
        severity: "error",
        field: "status",
        message: "On-chain agent status is not Active",
        expected: "Active",
        actual: record.status,
      });
    }

    const hasAgentUri = typeof record.agent_uri === "string" && record.agent_uri.trim().length > 0;
    if (!hasAgentUri) {
      issues.push({
        severity: "error",
        field: "agent_uri",
        message: "Registered agent has empty agent_uri",
      });
    }

    let cardFetched = false;
    let rawCardText = params.customCardRawText ?? null;
    if (rawCardText === null && hasAgentUri && record.agent_uri) {
      try {
        const res = await this.fetchWithTimeout(record.agent_uri);
        if (res.ok) {
          rawCardText = await res.text();
          cardFetched = true;
        } else {
          issues.push({
            severity: "error",
            field: "card_fetch",
            message: `Agent Card URI returned HTTP ${res.status}`,
            expected: "200",
            actual: String(res.status),
          });
        }
      } catch (err) {
        issues.push({
          severity: "error",
          field: "card_fetch",
          message: `Failed fetching Agent Card URI: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    } else if (rawCardText !== null) {
      cardFetched = true;
    }

    let fetchedCardSha256Hex: string | null = null;
    let hashMatchesOnChain = false;
    let badgePresent = false;
    let badgeWellFormed = false;

    if (rawCardText !== null) {
      fetchedCardSha256Hex = crypto.createHash("sha256").update(rawCardText, "utf8").digest("hex");
      const expectedHash = (record.metadata_hash_hex ?? "").toLowerCase();
      hashMatchesOnChain = expectedHash.length === 64 && fetchedCardSha256Hex === expectedHash;
      if (!hashMatchesOnChain) {
        issues.push({
          severity: "error",
          field: "metadata_hash",
          message: "Fetched Agent Card SHA-256 does not match on-chain metadata_hash",
          expected: expectedHash || "(64-char sha256)",
          actual: fetchedCardSha256Hex,
        });
      }

      try {
        const cardJson = JSON.parse(rawCardText) as {
          capabilities?: {
            extensions?: Array<{
              uri?: string;
              params?: {
                tokenAddress?: string;
                owner?: { account?: string };
                contracts?: { cis8004?: string; cis8?: string };
              };
            }>;
          };
        };
        const badgeExt = cardJson.capabilities?.extensions?.find(
          (ext) => ext.uri === CONCORDIUM_BADGE_EXTENSION_URI,
        );
        badgePresent = Boolean(badgeExt);
        if (!badgeExt) {
          issues.push({
            severity: "error",
            field: "badge",
            message: `Missing A2A extension ${CONCORDIUM_BADGE_EXTENSION_URI}`,
          });
        } else {
          const extTokenAddr = badgeExt.params?.tokenAddress ?? "";
          const extOwner = badgeExt.params?.owner?.account ?? "";
          const cis8004Coord = `${netCfg.caip2}:${netCfg.cis8004Contract.index}.${netCfg.cis8004Contract.subindex}`;
          const tokenMatches = extTokenAddr.endsWith(`/${`cis-2:${record.token_address}`}`) || extTokenAddr === record.token_address;
          const ownerMatches = extOwner.endsWith(`:${record.owner_account}`) || extOwner === record.owner_account;
          const contractMatches =
            !badgeExt.params?.contracts?.cis8004 || badgeExt.params.contracts.cis8004 === cis8004Coord;
          badgeWellFormed = tokenMatches && ownerMatches && contractMatches;
          if (!badgeWellFormed) {
            issues.push({
              severity: "error",
              field: "badge.params",
              message: "Agent Card badge extension fields do not match on-chain token/owner/contract",
              expected: `${record.token_address} / ${record.owner_account} / ${cis8004Coord}`,
              actual: `${extTokenAddr} / ${extOwner} / ${badgeExt.params?.contracts?.cis8004 ?? "missing"}`,
            });
          }
        }
      } catch {
        issues.push({
          severity: "error",
          field: "agent_card_json",
          message: "Fetched Agent Card body is not valid JSON",
        });
      }
    }

    if (params.expectedCis8Key) {
      const ref = record.external_reference;
      const boundPub = ref?.kind === "Cis8" ? ref.key?.public_key_hex?.toLowerCase() : undefined;
      const boundNs = ref?.kind === "Cis8" ? ref.key?.namespace : undefined;
      const wantPub = params.expectedCis8Key.publicKeyHex.toLowerCase().replace(/^0x/, "");
      if (boundPub !== wantPub || boundNs !== params.expectedCis8Key.namespace) {
        issues.push({
          severity: "error",
          field: "external_reference",
          message: "External EVM/Solana key is not bound to this CIS-8004 agent via CIS-8",
          expected: `${params.expectedCis8Key.namespace}:${wantPub}`,
          actual: ref ? `${boundNs ?? "none"}:${boundPub ?? "none"}` : "none",
        });
      }
    }

    const badgeValid =
      statusActive &&
      hasAgentUri &&
      cardFetched &&
      hashMatchesOnChain &&
      badgePresent &&
      badgeWellFormed &&
      issues.length === 0;

    return {
      network,
      tokenAddress: record.token_address,
      tokenId: record.token_id,
      ownerAccount: record.owner_account,
      agentWallet: record.agent_wallet,
      agentUri: record.agent_uri,
      onChainHashHex: record.metadata_hash_hex,
      fetchedCardSha256Hex,
      status: record.status,
      badgeValid,
      externalReference:
        record.external_reference?.kind === "Cis8" && record.external_reference.key
          ? {
              kind: "Cis8",
              contractAddress: record.external_reference.contract_address,
              key: record.external_reference.key,
            }
          : null,
      checks: {
        onChainAgentFound: true,
        statusActive,
        hasAgentUri,
        cardFetched,
        hashMatchesOnChain,
        badgePresent,
        badgeWellFormed,
      },
      issues,
      sourceMode,
      checkedAtUtc: now,
    };
  }
}
