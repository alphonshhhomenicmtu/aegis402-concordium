# Aegis402: Cross-Chain Trusted Agent Firewall & Sponsored x402 Gateway on Concordium

**Live Interactive Console:** https://alphonshhhomenicmtu.github.io/aegis402-concordium/  
**Technical & Grants Pitch Deck (PDF):** https://alphonshhhomenicmtu.github.io/aegis402-concordium/aegis402-grants-deck.pdf  
**Grants Milestone & KPI Annex:** [docs/GRANTS_MILESTONES.md](docs/GRANTS_MILESTONES.md)  
**1080p Demo Video (YouTube):** https://www.youtube.com/watch?v=0UTSsZeiQyw  
**Video Mirror (Google Drive):** https://drive.google.com/file/d/18gysftszU5nAEPHvOBOJhd3-4cg1SE46/view?usp=sharing

Built for the **Concordium Trusted Agents Hackathon (Encode Club)** and **75M CCD Grants Track** on **Concordium Testnet (`ccd:4221332d34e1694168c2a0c0b3fd0f27`)**.

Aegis402 upgrades existing Ethereum (`eip155:*`) and Solana (`solana:mainnet`) AI agents with an accountable **CIS-8004 (`<12802,0>`)** identity and **Verified by Concordium Badge**, cryptographically bound external keys via **CIS-8 (`<12801,0>`)**, privacy-preserving **Verify & Access** ZKP attribute checks (`IdStatementBuilder`), gas-sponsored **`@x402/concordium`** HTTP 402 settlement (`CCD` and Concordium PLTs `USDR` / `EURR`), and **EU AI Act Article 12** tamper-evident audit dossiers.

## Architecture

```
EVM (secp256k1) / Solana (ed25519) Agent
   │
   ├─► 1. Sign Intent (ethereum-personal-sign / solana-ed25519)
   ├─► 2. Concordium CIS-8004 <12802,0> & CIS-8 <12801,0> Badge + Card SHA-256 Gate
   ├─► 3. Session-Bound Verify & Access ZKP Gate (age >= 18/21 + ISO-3166 sanctions policy, zero PII)
   ├─► 4. Hardened @x402/concordium 9-Rule Facilitator (V1 Sponsored CCD + USDR/EURR PLTs, LRU replay lock, spend caps)
   └─► 5. EU AI Act Art. 12 SHA-256 Sealed Audit Record + Interactive 5-Attack Breaker Lab
```

## Protocol Security Hardening (41/41 Tests Verified)

- **x402 Payment Authorization & PLT Settlement**:
  - Server-authoritative binding of `payTo`, exact atomic `amount`, `feePayer`, `network`, and `CCD` vs CBOR `TokenUpdate` PLT (`USDR` / `EURR`) token ID and decimals (`ERR_PAYMENT_INVALID`).
  - Bounded O(1) LRU + TTL replay cache with synchronous in-flight locks preventing both sequential nonce reuse and concurrent `Promise.all` settlement races (`ERR_REPLAY`).
  - Strict expiry bounds (`now < expiry <= now + min(600s, maxTimeoutSeconds)`) (`ERR_EXPIRED`) and strict Base64/UTF-8/prototype-pollution `PAYMENT-SIGNATURE` header validation (`ERR_MALFORMED_HEADER`).
  - Per-agent and per-payer rolling velocity limits and 24-hour spending cap circuit breakers (`ERR_CAP_EXCEEDED`).
- **Concordium Web3 ID / ZK Attribute Policy Gate**:
  - `IdStatementBuilder` age thresholds (`>= 18` / `>= 21`, `ERR_UNDERAGE`) and ISO-3166-1 alpha-2 sanctions denylists / jurisdiction allowlists (`addNonMembership` / `addMembership`, `ERR_JURISDICTION_BLOCKED`).
  - Cryptographic challenge freshness binding across `sessionId`, `resourcePath`, `agentAddress`, and CIS-8004 `ownerAccount` to block cross-session proof replay (`ERR_REPLAY`) and post-signing attribute tampering (`ERR_INVALID_PROOF`).
- **Deterministic Offline Testnet Preflight Validator**:
  - [`scripts/preflight-testnet.ts`](scripts/preflight-testnet.ts) (`npm run preflight:testnet`) validates 3-wallet `.export` JSON schemas (`owner`, `payer`, `sponsor`), x402 Rules 4 & 9 topology, CIS-8004 `<12802,0>` Update signing, dual CIS-8 proofs, and sponsored `CCD` + `USDR` PLT settlement offline before touching live Testnet.

## Workspace Packages

- [`packages/core`](packages/core): Cross-chain CIS-8 key signers (`viem` EVM + `node:crypto` Solana Ed25519), Concordium Testnet gRPC v2 client (`@concordium/web-sdk`), hosted Agent Registry MCP client (`network: "testnet"`), hardened ZKP `IdStatementBuilder` gate, `@x402/concordium` V1 sponsored `CCD` + PLT gateway/facilitator engine, replay cache & spend-cap circuit breakers, offline Testnet preflight validator, 5-attack Breaker Lab harness, and EU AI Act Art. 12 compliance ledger.
- [`packages/gateway`](packages/gateway): Express HTTP gateway (`/.well-known/agent-card.json`, `/api/verify-badge`, `/api/chain-snapshot`, `/api/protected/alpha-signal`, `/api/facilitator/{supported,verify,settle}`, `/api/breaker/run`, `/api/audit/export`), custom `aegis402-mcp` stdio MCP server (`@modelcontextprotocol/sdk`), and CLI (`aegis402-cli`).
- [`packages/web`](packages/web): React 19 + Vite console with explicit settlement mode badging (`live-testnet-bft` vs `facilitator-verified-simulated`), interactive Breaker Lab, and Art. 12 JSON export.

## Quick Start

```bash
npm install
npm run typecheck
npm run build
npm run preflight:testnet
npm test
```

Run live Testnet read-only gRPC + hosted MCP integration tests alone:

```bash
npm run test:live
```

Validate offline + live read-only Testnet pipeline, or execute live Testnet minting & sponsored settlement with 3 Concordium Testnet wallet exports:

```bash
npm run demo:live-testnet -- --dry-run

CONCORDIUM_OWNER_WALLET_JSON_PATH=/path/to/owner.export \
CONCORDIUM_PAYER_WALLET_JSON_PATH=/path/to/payer.export \
CONCORDIUM_SPONSOR_WALLET_JSON_PATH=/path/to/sponsor.export \
npm run preflight:testnet && npm run demo:live-testnet
```

Start gateway + UI in development:

```bash
npm run dev:gateway
npm run dev:web
```
