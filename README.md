# Aegis402: Cross-Chain Trusted Agent Firewall & Sponsored x402 Gateway on Concordium

**Live Interactive Console:** https://alphonshhhomenicmtu.github.io/aegis402-concordium/  
**Technical & Grants Pitch Deck (PDF):** https://alphonshhhomenicmtu.github.io/aegis402-concordium/aegis402-grants-deck.pdf  
**Grants Milestone & KPI Annex:** [docs/GRANTS_MILESTONES.md](docs/GRANTS_MILESTONES.md)  
**Public narrated demo (YouTube):** https://www.youtube.com/watch?v=muiGNDNXgh8  
**Earlier public mirror (Google Drive):** https://drive.google.com/file/d/18gysftszU5nAEPHvOBOJhd3-4cg1SE46/view?usp=sharing  
**Current narrated cut:** [`demo-video/aegis402-demo-narrated-1080p.mp4`](demo-video/aegis402-demo-narrated-1080p.mp4). H.264 + AAC, 105.9 s, 5,134,600 bytes, probed 2026-11-27. Public YouTube: https://www.youtube.com/watch?v=muiGNDNXgh8. An earlier local file, `demo-video/aegis402-demo-1080p.mp4`, is 23,783,491 bytes and is not the submission video.

Built for the **Concordium Trusted Agents Hackathon (Encode Club)** and the **75M CCD Grants Track**. The scripts target **Concordium Testnet (`ccd:4221332d34e1694168c2a0c0b3fd0f27`)**. The hackathon prize pool in the project plan is 3M CCD. The grants track is the separate 75M CCD program (about $200k in `SUBMISSION_READY.md`). Mainnet KPIs in that packet are a roadmap. They are not shipped settlements.

Aegis402 upgrades existing Ethereum (`eip155:*`) and Solana (`solana:mainnet`) AI agents with an accountable **CIS-8004 (`<12802,0>`)** identity and **Verified by Concordium Badge**, cryptographically bound external keys via **CIS-8 (`<12801,0>`)**, privacy-preserving **Verify & Access** ZKP attribute checks (`IdStatementBuilder`), gas-sponsored **`@x402/concordium`** HTTP 402 settlement (`CCD` and Concordium PLTs `USDR` / `EURR`), and **EU AI Act Article 12** tamper-evident audit dossiers.

## Architecture

```
EVM (secp256k1) / Solana (ed25519) Agent
   │
   ├─► 1. Sign Intent (ethereum-personal-sign / solana-ed25519)
   ├─► 2. Concordium CIS-8004 <12802,0> & CIS-8 <12801,0> Badge + Card SHA-256 Gate
   ├─► 3. Session-Bound Verify & Access ZKP Gate (age >= 18/21 + ISO-3166 sanctions policy, zero PII)
   ├─► 4. Hardened @x402/concordium 9-Rule Facilitator (V1 Sponsored CCD + USDR/EURR PLTs, LRU replay lock, spend caps)
   │      └─ 4a. Per-request AEGIS402_INTENT v1 signature, checked before any replay lock or budget
   └─► 5. EU AI Act Art. 12 SHA-256 Sealed Audit Record + Interactive 6-Attack Breaker Lab
```

## Protocol security hardening (64/64 tests on 2026-11-29)

`npm test` (Vitest 3.2.7) passed **64/64** across 13 files. Two of those tests, in `tests/liveTestnetRead.test.ts`, are live read-only calls to Testnet gRPC and the hosted agent-registry MCP. They read public CIS-8004 badge `#1517` (`JyP9YMpZiLonUUpnUG9Xc`). That badge's agent URI is `erintipiter-pixel/trusted-agent-receipts`. It is a public registry sample. This repository has no `docs/live-testnet-receipt.json` and no CCDExplorer transaction hash from a wallet we control. `npm run demo:live-testnet -- --dry-run` does not broadcast. `--register-only` sends one `CIS-8004.register` update and was not run here. A mint plus sponsored settlement still needs three Testnet `.export` wallets and `npm run demo:live-testnet` without `--dry-run`. The narrated MP4 is a console walkthrough. It is not that missing receipt.

- **Per-request intent signature (`AEGIS402_INTENT` v1)**:
  - The CIS-8 registration signature only shows that a key belongs to a Concordium account. It is public once registered, so it no longer authorizes anything. For every paid call the agent signs `AEGIS402_INTENT|v1|network|resourcePath|tokenAddress|challengeId|nonce|issuedAt|expiresAt|ownerAccount|payerAccount|payToAccount|asset|amountAtomic|sha256(intentSummary)` with the same CIS-8 key (`ethereum-personal-sign` or `solana-ed25519`). Accounts are signed in canonical alias-0 form.
  - The gateway checks it after the x402 binding check and before the replay lock and the velocity/daily-cap reservation. It fails closed on: no intent (`INTENT_SIGNATURE_REQUIRED`), bad signature, rogue key or wrong scheme (`INTENT_SIGNATURE_INVALID`), another challenge, resource, badge or owner (`INTENT_CONTEXT_MISMATCH`), a swapped `intentSummary` (`INTENT_SUMMARY_MISMATCH`), an expired, future-dated or over-300 s window (`INTENT_EXPIRED` / `INTENT_NOT_YET_VALID` / `INTENT_WINDOW_TOO_LONG`), another payer, recipient, asset or amount (`INTENT_PAYMENT_MISMATCH`), and a reused nonce (`INTENT_REPLAY`, 409).
  - A replayer who pays with their own account can no longer drain an honest agent's caps. `tests/requestIntentP1.test.ts` shows the hijacked call settling with HTTP 200 when the gate is switched off, and blocked with 403 when it is on.
  - Art. 12 records now keep the two signatures apart. `intentSignatureHex` is the per-request signature and `cis8BindingSignatureHex` is the static key binding. Each record also stores `intentSummarySha256Hex` and a `requestIntent` block (status, reason, nonce, window, signed payload SHA-256, and `intentSummarySigned`).
  - The 402 challenge advertises the format under `extensions.aegisRequestIntent`. The CLI has `sign-intent-demo [evm|solana]`. The MCP server adds `build_request_intent_message` (it returns the message to sign; keys never reach the server) and `verify_request_intent_signature`. The web console shows the intent status, nonce and expiry, and Breaker Lab attack 6 replays a hijacked intent.
- **x402 Payment Authorization & PLT Settlement**:
  - Server-authoritative binding of `payTo`, exact atomic `amount`, `feePayer`, `network`, and `CCD` vs CBOR `TokenUpdate` PLT (`USDR` / `EURR`) token ID and decimals (`ERR_PAYMENT_INVALID`).
  - Bounded O(1) LRU + TTL replay cache with synchronous in-flight locks preventing both sequential nonce reuse and concurrent `Promise.all` settlement races (`ERR_REPLAY`).
  - Strict expiry bounds (`now < expiry <= now + min(600s, maxTimeoutSeconds)`) (`ERR_EXPIRED`) and strict Base64/UTF-8/prototype-pollution `PAYMENT-SIGNATURE` header validation (`ERR_MALFORMED_HEADER`).
  - Per-agent and per-payer rolling velocity limits and 24-hour spending cap circuit breakers (`ERR_CAP_EXCEEDED`).
  - Alias-aware account checks: Concordium account aliases share one nonce space, so the sender/sponsor/`payTo` separation rules and the `(sender, nonce)` replay key compare canonical (alias 0) addresses. The payment window is always the server's 120 s; a client-supplied `accepted.maxTimeoutSeconds` is ignored.
- **Concordium Web3 ID / ZK Attribute Policy Gate**:
  - `IdStatementBuilder` age thresholds (`>= 18` / `>= 21`, `ERR_UNDERAGE`) and ISO-3166-1 alpha-2 sanctions denylists / jurisdiction allowlists (`addNonMembership` / `addMembership`, `ERR_JURISDICTION_BLOCKED`).
  - `wallet-zkp` presentations fail closed unless the Ed25519 signer key is a trust anchor for the holder account (`resolveTrustedWalletSignerKeys`, reason `UNTRUSTED_ZKP_SIGNER`). The default gateway configures no anchor, so a self-generated key cannot vouch for age or residency.
  - The CIS-8 proof's `concordiumAccount` must equal the CIS-8004 badge owner (`CIS8_OWNER_MISMATCH`).
  - Cryptographic challenge freshness binding across `sessionId`, `resourcePath`, `agentAddress`, and CIS-8004 `ownerAccount` to block cross-session proof replay (`ERR_REPLAY`) and post-signing attribute tampering (`ERR_INVALID_PROOF`).
- **Deterministic Offline Testnet Preflight Validator**:
  - [`scripts/preflight-testnet.ts`](scripts/preflight-testnet.ts) (`npm run preflight:testnet`) validates 3-wallet `.export` JSON schemas (`owner`, `payer`, `sponsor`), x402 Rules 4 & 9 topology, CIS-8004 `<12802,0>` Update signing, dual CIS-8 proofs, and sponsored `CCD` + `USDR` PLT settlement offline before touching live Testnet.

## Workspace Packages

- [`packages/core`](packages/core): Cross-chain CIS-8 key signers (`viem` EVM + `node:crypto` Solana Ed25519), Concordium Testnet gRPC v2 client (`@concordium/web-sdk`), hosted Agent Registry MCP client (`network: "testnet"`), hardened ZKP `IdStatementBuilder` gate, `@x402/concordium` V1 sponsored `CCD` + PLT gateway/facilitator engine, replay cache & spend-cap circuit breakers, offline Testnet preflight validator, 6-attack Breaker Lab harness, and EU AI Act Art. 12 compliance ledger.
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

Validate offline + live read-only Testnet pipeline, or execute live Testnet minting. Owner, payer, and sponsor are three required export paths. Owner never defaults to the payer. `CONCORDIUM_WALLET_JSON_PATH` is rejected. The default `AEGIS_AGENT_URI` is `https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json`. Host that card before a real mint.

`npm run demo:live-testnet -- --dry-run` reads Testnet and serializes a CIS-8004 `register` parameter. It does not broadcast. `--register-only` and `--single-tx` send one `CIS-8004.register` update and skip the x402 settle. A run with no flag sends that register and then the sponsored 0.01 CCD settlement.

```bash
npm run demo:live-testnet -- --dry-run

CONCORDIUM_OWNER_WALLET_JSON_PATH=/path/to/owner.export \
CONCORDIUM_PAYER_WALLET_JSON_PATH=/path/to/payer.export \
CONCORDIUM_SPONSOR_WALLET_JSON_PATH=/path/to/sponsor.export \
npm run preflight:testnet && npm run demo:live-testnet -- --register-only
```

Start gateway + UI in development:

```bash
npm run dev:gateway
npm run dev:web
```
