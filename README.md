# Aegis402 — Cross-Chain Trusted Agent Firewall & Sponsored x402 Gateway on Concordium

**Live Interactive Console:** https://alphonshhhomenicmtu.github.io/aegis402-concordium/  
**Technical & Grants Pitch Deck (PDF):** https://alphonshhhomenicmtu.github.io/aegis402-concordium/aegis402-grants-deck.pdf  
**1080p Demo Video (YouTube):** https://www.youtube.com/watch?v=0UTSsZeiQyw  
**Video Mirror (Google Drive):** https://drive.google.com/file/d/18gysftszU5nAEPHvOBOJhd3-4cg1SE46/view?usp=sharing

Built for the **Concordium Trusted Agents Hackathon (Encode Club)** on **Concordium Testnet (`ccd:4221332d34e1694168c2a0c0b3fd0f27`)**.

Aegis402 upgrades existing Ethereum (`eip155:*`) and Solana (`solana:mainnet`) AI agents with an accountable **CIS-8004 (`<12802,0>`)** identity & **Verified by Concordium Badge**, cryptographically bound external keys via **CIS-8 (`<12801,0>`)**, privacy-preserving **Verify & Access** ZKP attribute checks (`IdStatementBuilder`), gas-sponsored **`@x402/concordium`** HTTP 402 settlement, and **EU AI Act Article 12** tamper-evident audit dossiers.

## Architecture

```
EVM (secp256k1) / Solana (ed25519) Agent
   │
   ├─► 1. Sign Intent (ethereum-personal-sign / solana-ed25519)
   ├─► 2. Concordium CIS-8004 <12802,0> & CIS-8 <12801,0> Badge + Card SHA-256 Gate
   ├─► 3. Zero-Knowledge Verify & Access Gate (IdStatementBuilder, zero PII retained)
   ├─► 4. @x402/concordium ExactConcordiumScheme 9-Rule Facilitator (V1 Sponsored CCD)
   └─► 5. EU AI Act Art. 12 SHA-256 Sealed Audit Record + Interactive 5-Attack Breaker Lab
```

## Workspace Packages

- [`packages/core`](packages/core): Cross-chain CIS-8 key signers (`viem` EVM + `node:crypto` Solana Ed25519), Concordium Testnet gRPC v2 client (`@concordium/web-sdk`), hosted Agent Registry MCP client (`network: "testnet"`), ZKP `IdStatementBuilder` gate, `@x402/concordium` V1 sponsored gateway/facilitator engine, 5-attack Breaker Lab harness, and EU AI Act Art. 12 compliance ledger.
- [`packages/gateway`](packages/gateway): Express HTTP gateway (`/.well-known/agent-card.json`, `/api/verify-badge`, `/api/chain-snapshot`, `/api/protected/alpha-signal`, `/api/facilitator/{supported,verify,settle}`, `/api/breaker/run`, `/api/audit/export`), custom `aegis402-mcp` stdio MCP server (`@modelcontextprotocol/sdk`), and CLI (`aegis402-cli`).
- [`packages/web`](packages/web): React 19 + Vite console with explicit settlement mode badging (`live-testnet-bft` vs `facilitator-verified-simulated`), interactive Breaker Lab, and Art. 12 JSON export.

## Quick Start

```bash
npm install
npm run typecheck
npm run build
npm test
```

Run live Testnet read-only gRPC + hosted MCP integration tests alone:

```bash
npm run test:live
```

Start gateway + UI in development:

```bash
npm run dev:gateway
npm run dev:web
```
