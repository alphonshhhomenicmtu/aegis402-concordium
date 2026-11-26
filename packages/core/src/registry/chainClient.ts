import {
  AccountAddress,
  CIS0,
  ContractAddress,
  cis0Supports,
  tokenAddressFromBase58,
  tokenAddressToBase58,
  type InstanceInfo,
} from "@concordium/web-sdk";
import { ConcordiumGRPCNodeClient, credentials } from "@concordium/web-sdk/nodejs";
import { CONCORDIUM_NETWORKS, type ConcordiumNetworkId } from "../constants.js";

export interface ConcordiumChainSnapshot {
  network: ConcordiumNetworkId;
  grpcEndpoint: string;
  bestBlockHeight: string;
  lastFinalizedBlockHeight: string;
  genesisBlockHash: string;
  cis8004Contract: {
    index: number;
    subindex: number;
    name: string;
    owner: string;
    supportsCis8004: boolean;
    supportsCis2: boolean;
  };
  cis8Contract: {
    index: number;
    subindex: number;
    name: string;
    owner: string;
  };
}

export class ConcordiumChainClient {
  private readonly cfg;
  private readonly grpc: ConcordiumGRPCNodeClient;

  constructor(network: ConcordiumNetworkId = "testnet") {
    this.cfg = CONCORDIUM_NETWORKS[network];
    const creds = this.cfg.grpcUseTls
      ? credentials.createSsl()
      : credentials.createInsecure();
    this.grpc = new ConcordiumGRPCNodeClient(this.cfg.grpcHost, this.cfg.grpcPort, creds);
  }

  getGrpcClient(): ConcordiumGRPCNodeClient {
    return this.grpc;
  }

  getNetworkConfig() {
    return this.cfg;
  }

  /**
   * Computes canonical Base58Check CIS-2 agent token address for CIS-8004 token_id (u64 LE).
   */
  encodeAgentTokenAddress(tokenId: number | bigint): string {
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64LE(BigInt(tokenId), 0);
    return tokenAddressToBase58({
      contract: ContractAddress.create(
        BigInt(this.cfg.cis8004Contract.index),
        BigInt(this.cfg.cis8004Contract.subindex),
      ),
      id: buf.toString("hex"),
    });
  }

  /**
   * Parses a Base58Check CIS-2 agent badge string into contract coordinates + decimal token_id.
   */
  decodeAgentTokenAddress(tokenAddress: string): {
    contractIndex: number;
    contractSubindex: number;
    tokenIdHex: string;
    tokenIdDecimal: string;
  } {
    const parsed = tokenAddressFromBase58(tokenAddress);
    const idBuf = Buffer.from(parsed.id, "hex");
    const padded = Buffer.alloc(8);
    idBuf.copy(padded, 0, 0, Math.min(8, idBuf.length));
    const tokenIdDecimal = padded.readBigUInt64LE(0).toString(10);
    return {
      contractIndex: Number(parsed.contract.index),
      contractSubindex: Number(parsed.contract.subindex),
      tokenIdHex: parsed.id,
      tokenIdDecimal,
    };
  }

  async inspectAccount(accountBase58: string) {
    const addr = AccountAddress.fromBase58(accountBase58);
    const info = await this.grpc.getAccountInfo(addr);
    const nextNonce = await this.grpc.getNextAccountNonce(addr);
    return {
      address: accountBase58,
      amountMicroCcd: info.accountAmount.microCcdAmount.toString(),
      nextNonce: Number(nextNonce.nonce.value),
    };
  }

  async queryLiveChainSnapshot(): Promise<ConcordiumChainSnapshot> {
    const consensus = await this.grpc.getConsensusStatus();

    const cis8004Addr = ContractAddress.create(
      BigInt(this.cfg.cis8004Contract.index),
      BigInt(this.cfg.cis8004Contract.subindex),
    );
    const cis8Addr = ContractAddress.create(
      BigInt(this.cfg.cis8Contract.index),
      BigInt(this.cfg.cis8Contract.subindex),
    );

    const [cis8004Info, cis8Info, cis8004Supports] = await Promise.all([
      this.grpc.getInstanceInfo(cis8004Addr) as Promise<InstanceInfo>,
      this.grpc.getInstanceInfo(cis8Addr) as Promise<InstanceInfo>,
      cis0Supports(this.grpc, cis8004Addr, ["CIS-8004", "CIS-2"]),
    ]);

    const cis8004Flags = Array.isArray(cis8004Supports) ? cis8004Supports : [];
    const supports8004 =
      cis8004Flags[0]?.type === CIS0.SupportType.Support ||
      cis8004Flags[0]?.type === CIS0.SupportType.SupportBy;
    const supports2 =
      cis8004Flags[1]?.type === CIS0.SupportType.Support ||
      cis8004Flags[1]?.type === CIS0.SupportType.SupportBy;

    return {
      network: this.cfg.network,
      grpcEndpoint: `${this.cfg.grpcHost}:${this.cfg.grpcPort}`,
      bestBlockHeight: consensus.bestBlockHeight.toString(),
      lastFinalizedBlockHeight: consensus.lastFinalizedBlockHeight.toString(),
      genesisBlockHash: consensus.genesisBlock.toString(),
      cis8004Contract: {
        index: this.cfg.cis8004Contract.index,
        subindex: this.cfg.cis8004Contract.subindex,
        name: cis8004Info.name.value,
        owner: cis8004Info.owner.address,
        supportsCis8004: supports8004,
        supportsCis2: supports2,
      },
      cis8Contract: {
        index: this.cfg.cis8Contract.index,
        subindex: this.cfg.cis8Contract.subindex,
        name: cis8Info.name.value,
        owner: cis8Info.owner.address,
      },
    };
  }
}
