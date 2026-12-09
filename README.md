# Aegis402: Cross-Chain Trusted Agent Firewall & Sponsored x402 Gateway on Concordium

**Live Interactive Console:** https://alphonshhhomenicmtu.github.io/aegis402-concordium/  
**Narrated Demo Video (YouTube, 1m46s):** https://www.youtube.com/watch?v=muiGNDNXgh8  
**Technical & Grants Pitch Deck (PDF):** https://alphonshhhomenicmtu.github.io/aegis402-concordium/aegis402-grants-deck.pdf  
**Grants Milestone & KPI Annex:** [docs/GRANTS_MILESTONES.md](docs/GRANTS_MILESTONES.md)

Aegis402 upgrades existing Ethereum (`eip155:*`) and Solana (`solana:mainnet`) AI agents with an accountable **CIS-8004 (`<12802,0>`)** identity and **Verified by Concordium Badge**, cryptographically bound external keys via **CIS-8 (`<12801,0>`)**, zero-PII **Verify & Access** ZKP attribute checks (`IdStatementBuilder`), gas-sponsored **`@x402/concordium`** HTTP 402 settlement (`CCD` and Concordium PLTs `USDR` / `EURR`), and a tamper-evident SHA-256 hash-chained **EU AI Act Article 12** compliance ledger.

Built for the **Concordium Trusted Agents Hackathon (Encode Club)** targeting **Concordium Testnet (`ccd:4221332d34e1694168c2a0c0b3fd0f27`)**, with a roadmap aligned to the **75M CCD Grants Program**.

---

## 60-Second Judge Verification

### 1. Live Concordium Testnet Verification Links (30 Seconds)
- **Live CIS-8004 Agent Registry Contract (`<12802,0>`):** https://ccdexplorer.io/testnet/contract/12802/0
- **Live CIS-8 External Key Registry Contract (`<12801,0>`):** https://ccdexplorer.io/testnet/contract/12801/0
- **Hosted Aegis402 Agent Card:** https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json
- **Live Interactive Console:** https://alphonshhhomenicmtu.github.io/aegis402-concordium/

### 2. Narrated Demo Walkthrough (`1m46s` / `105.9s` on YouTube — under 3-min limit)
1. **Architecture Overview** — Upgrading EVM & Solana AI agents with accountable Concordium CIS-8004 identity, zero-PII Verify & Access ZKP, gas-sponsored `@x402/concordium` settlement, and EU AI Act Art. 12 logging.
2. **Live Concordium Testnet Read & CIS-8 Passport** — Testnet gRPC v2 consensus check, CIS-8004 `<12802,0>`, CIS-8 `<12801,0>`, and Agent Card SHA-256 verification against a public Testnet registry sample *(read-only public sample; not an Aegis402-controlled mint)*.
3. **Verify & Access ZKP + `@x402/concordium` 9-Rule Flow** — `IdStatementBuilder` age check (zero PII) + 9-rule V1 sponsored settlement flow.
4. **Adversarial Breaker Lab** — Firing fail-closed exploit scenarios against the policy firewall (expanded to 6 attacks in current `main`, including hijacked/replayed `AEGIS402_INTENT v1`).
5. **EU AI Act Article 12 Audit Ledger** — SHA-256 hash-chained tamper-evident compliance dossier export.
6. **Open-Source Roadmap & Honest Testnet Scope** — Apache-2.0 workspace summary and explicit disclosure that the walkthrough does not broadcast a controlled-wallet Testnet write transaction.

### 3. Interactive Console — Live Testnet Reads + Simulated x402 Sandbox (<30 Seconds)
On GitHub Pages, the console queries **live Concordium Testnet telemetry and CIS-8004/CIS-8 badges directly in the browser** via Concordium's CORS-enabled hosted Testnet Indexer (`agent-registry-indexer.concordium.com`) and Agent Registry MCP (`agent-registry-mcp.concordium.com`), while running x402 settlement and Breaker Lab evaluations in an explicitly badged **Simulated x402 Sandbox (`facilitator-verified-simulated`)** with zero fabricated CCDExplorer transaction links. Running locally (`npm run dev:gateway && npm run dev:web`) connects the exact same UI to the Express gateway and direct Testnet gRPC v2.

1. **Live Testnet CIS-8004 & CIS-8 Verification:** Open **Identity & x402 Gateway**. Watch live Testnet block height and CIS-8004 `<12802,0>` / CIS-8 `<12801,0>` badge verification load automatically for public sample `#2042` (`JyP9Yc4Kb442egVza5atw`, CIS-8 bound), or click **Live Fail-Closed Sample (#1517 · Card 404)** to watch Aegis402 fail closed on an unreachable off-chain Agent Card. You can also paste any live Testnet CIS-2 badge address.
2. **Happy Path (ZKP + `AEGIS402_INTENT v1` + 9-Rule x402):** Select `EVM Key` or `Solana Key` and `ZKP Policy: Age >= 18`, then click **Run Verified x402 Call**. Confirm `HTTP 200`, the verified `AEGIS402_INTENT v1` nonce/expiry block, all 9 `@x402/concordium` facilitator rule checks, and the settlement receipt.
3. **Adversarial Breaker Lab (6/6 Fail-Closed):** Switch to **Adversarial Breaker Lab** and click **Run All 6 Attacks**. Confirm `6 / 6` blocked with `0` policy bypasses.
4. **EU AI Act Article 12 Hash-Chained Dossier:** Switch to **EU AI Act Art. 12 Ledger**, click **Verify SHA-256 Chain** to cryptographically validate every `seq`, `prevHash`, and `recordSha256Hex`, then click **Export Art. 12 JSON** (independently verifiable offline via `aegis402-cli verify-audit-bundle <file.json>`).

---

## Architecture

```
EVM (secp256k1) / Solana (ed25519) Agent
   │
   ├─► Stage 1: CIS-8 Key Binding + Per-Request AEGIS402_INTENT v1 Signature
   ├─► Stage 2: Concordium CIS-8004 <12802,0> & CIS-8 <12801,0> Badge + Agent Card SHA-256 Gate
   ├─► Stage 3: Session-Bound Verify & Access ZKP Gate (IdStatementBuilder, ISO-3166 sanctions, zero PII)
   ├─► Stage 4: Hardened @x402/concordium 9-Rule Facilitator (V1 Sponsored CCD + USDR/EURR PLTs)
   │      ├─ 4a. AEGIS402_INTENT v1 verified BEFORE replay lock or spend-cap reservation
   │      ├─ 4b. Fail-closed durable replay caches (no pre-TTL eviction; atomic disk reload on restart)
   │      └─ 4c. Per-agent velocity & 24h spend-cap circuit breaker (atomic rollback on failed settle)
   └─► Stage 5: EU AI Act Art. 12 SHA-256 Hash-Chained Audit Ledger (seq, prevHash, verifyChain) + Breaker Lab
```

---

## Core Protocol Mechanisms

### 1. The 9 `@x402/concordium` Facilitator Verification Rules & BFT Finality

Before sponsoring gas (`addSponsorSignature`) or broadcasting a V1 transaction, `ExactConcordiumScheme.verify()` and `validatePaymentAuthorizationBindings()` enforce all **9 `@x402/concordium` Facilitator Rules**:

| # | Rule | Enforced Invariant | Rejection Code(s) |
|---|---|---|---|
| **1** | **Transaction version** | Must be a valid Concordium V1 sponsored transaction deserializable from JSON. | `invalid_transaction_format`, `invalid_transaction_version` |
| **2** | **Sender identity** | `header.sender` must equal `payload.sender` and decode as valid Base58Check. | `missing_sender`, `invalid_sender_address`, `sender_header_mismatch` |
| **3** | **Sponsor identity** | `header.sponsor.account` must equal the facilitator's own sponsor address. | `missing_sponsor_in_header`, `sponsor_mismatch` |
| **4** | **Transfer destination** | Recipient must match server-authoritative `PaymentRequirements.payTo`, and canonical alias-0 `sender !== payTo`. | `missing_recipient`, `recipient_mismatch`, `sender_as_recipient` |
| **5** | **Exact atomic amount** | Transfer amount must match server-authoritative `PaymentRequirements.amount` in atomic units (client `accepted.amount` is ignored). | `amount_mismatch` |
| **6** | **Asset type** | Native `CCD` requires `transfer`/`transferWithMemo`; Concordium PLTs (`USDR` / `EURR`) require CBOR `tokenUpdate` with matching `tokenId` and decimals. | `asset_type_mismatch`, `token_id_mismatch` |
| **7** | **Expiry window** | `now < expiry <= now + 120s` (reconciled Aegis402 server window, strictly `<= 600s` `@x402/concordium` SDK ceiling; client `accepted.maxTimeoutSeconds` is ignored). | `transaction_expired`, `expiry_too_far_in_future` |
| **8** | **Sender signature** | Sender's Ed25519 signature(s) are cryptographically verified against on-chain Concordium account credentials (`getAccountInfo`). | `missing_sender_signature`, `invalid_sender_signature`, `signature_verification_failed` |
| **9** | **Payload safety** | Exactly one operation; sponsor cannot be sender or recipient (compared in canonical alias-0 account form). | `sponsor_as_sender`, `sponsor_as_recipient`, `unexpected_transaction_type` |

**BFT Finality Confirmation (`live-testnet-bft`):** On `POST /api/protected/alpha-signal` (and `/api/facilitator/settle`), `ExactConcordiumScheme.settle()` re-runs all 9 rules, adds the sponsor signature (`addSponsorSignature`), broadcasts the V1 transaction over Concordium gRPC v2 (`submitTransaction`), blocks on `waitForFinalization(txHash, finalizationTimeoutMs)` (`requireFinalization: true`, default `60s`), and runs a defense-in-depth post-finalization check confirming finalized on-chain `sender` and `recipient === PaymentRequirements.payTo` before releasing `/api/protected/alpha-signal` (`HTTP 200`).

### 2. CIS-8004 (`<12802,0>`) Badge + Agent Card SHA-256 Binding & ERC-8004 Scope

- **On-chain anchor:** Registering an agent on CIS-8004 (`<12802,0>`) commits `owner_account`, `agent_uri` (`/.well-known/agent-card.json`), `metadata_hash_hex` (32-byte SHA-256 digest), `external_reference` (CIS-8 `<12801,0>` EVM/Solana key binding), and `status` (`Active` / `Revoked`).
- **Fail-closed off-chain verification:** `ConcordiumRegistryClient.verifyAgentBadge()` queries the on-chain CIS-8004 record, fetches the raw UTF-8 Agent Card at `agent_uri`, computes `sha256(rawCardText)`, and rejects with `CARD_HASH_MISMATCH` unless `fetchedCardSha256Hex === metadata_hash_hex`. It also verifies the normative A2A badge extension (`https://docs.concordium.com/a2a-extensions/concordium-badge/v1`) matches the on-chain `token_address`, `owner_account`, and CIS-8004 contract coordinates, and enforces `intentProof.concordiumAccount === badge.ownerAccount` (canonical alias-0, `CIS8_OWNER_MISMATCH`).
- **ERC-8004 scope:** V1 enforces CIS-8004 identity registration, CIS-8 cross-chain key binding, revocation status, and Agent Card integrity. ERC-8004 reputation and validation registry contracts are not yet deployed on Concordium Testnet and are scoped to Grants Milestone 2 ([docs/GRANTS_MILESTONES.md](docs/GRANTS_MILESTONES.md)).

### 3. Concordium Web3 ID ZKP Verification Architecture & Trust-Anchor Modes

Aegis402 separates cryptographic policy statement construction from proof attestation modes so operators and auditors have full transparency:

1. **Cryptographic Policy Statements (`@concordium/web-sdk`):** `ZkpVerifyAccessGate.issueChallenge()` constructs every compliance policy using Concordium's real `IdStatementBuilder` (`addMinimumAge`, `addEUResidency`, and ISO-3166-1 alpha-2 `addMembership` / `addNonMembership` sanctions screening) and validates every issued statement with `verifyIdstatement()`.
2. **`wallet-zkp` Mode (Default on Live Route `POST /api/protected/alpha-signal`):** Verifies an Ed25519 signature over `computeWalletZkpBindingDigest(...)`—binding `challengeId`, `challengeHex`, `holderAccount`, `sessionId`, `resourcePath`, `agentAddress`, age, and jurisdiction claims—against an operator-configured trust anchor (`resolveTrustedWalletSignerKeys(holderAccount)`, such as a pinned Concordium Web3 ID verifier service key or account credential key). **Fail-closed by default:** if no trust anchor is configured or the presented signer key is not pinned for `holderAccount`, the gateway rejects with `UNTRUSTED_ZKP_SIGNER`, preventing forged self-signed proofs. Direct in-process Concordium Web3 ID Bulletproofs verification against on-chain Identity Providers is planned as a drop-in verifier adapter once end-to-end browser wallet proof payloads are connected.
3. **`deterministic-verifier-fixture` Mode (Demos & Automated Tests Only):** Clearly labeled (`attestation: "simulated-fixture"`) for the guided `/api/demo/sponsored-call` endpoint, the Breaker Lab, and the static GitHub Pages preview. Rejected with `HTTP 403 ERR_INVALID_PROOF` on the live `POST /api/protected/alpha-signal` route unless explicitly opted in during isolated unit tests.

---

## Security Invariants, Reconciled Windows & Durable Replay Hardening

### Reconciled Expiry & Replay Retention Windows

Every interactive request-scoped window is reconciled to **120 seconds** across implementation constants (`packages/core/src/constants.ts`), MCP tool schemas, tests, and gateway enforcement:

| Mechanism / Store | Constant | Value | Enforcement & Guarantee |
|---|---|---|---|
| **x402 Payment Window** | `SERVER_MAX_TIMEOUT_SECONDS` | **120 s** | Server-authoritative `PaymentRequirements.maxTimeoutSeconds`; strictly `<= 600 s` (`@x402/concordium` Rule 7 ceiling `MAX_EXPIRY_OFFSET_SECONDS`). Client-supplied `accepted.maxTimeoutSeconds` is ignored. |
| **`AEGIS402_INTENT` v1 Window** | `REQUEST_INTENT_MAX_LIFETIME_SECONDS` | **120 s** (`±30 s` skew) | `expiresAt - issuedAt` must be in `1..120 s` (`INTENT_WINDOW_TOO_LONG`). Default builder lifetime is `120 s`. |
| **ZKP Verify & Access Challenge** | `DEFAULT_ZKP_CHALLENGE_TTL_MS` | **120 s** (`120,000 ms`) | Single-use challenge bound to `sessionId`, `resourcePath`, `agentAddress`, and `ownerAccount`. |
| **x402 Replay Cache (`ERR_REPLAY`)** | `DEFAULT_REPLAY_CACHE_TTL_MS` | **900 s** (`15 min`) | Strictly exceeds both the 120 s server window and 600 s SDK ceiling so a settled `(alias0Sender, nonce)` or `txDigest` can never age out while the Concordium tx remains valid. |
| **Intent Nonce Cache (`INTENT_REPLAY`)** | `expiresAt + 30 s` | **<= 150 s** | Retained until after `expiresAt + REQUEST_INTENT_CLOCK_SKEW_SECONDS`; once pruned, `INTENT_EXPIRED` unconditionally blocks replay. |
| **Consumed ZKP Challenge Store** | `policy.expiresAtUtc` | **120 s** | Deleted from active challenges upon redemption and retained in `consumedChallenges` until exact expiry (`CHALLENGE_REPLAYED`). |

### Hardened Replay, Concurrency, Budget & Canonicalization Guarantees

- **Zero Pre-TTL Eviction (Flood-Proof Fail-Closed Capacity Guard):** `BoundedReplayCache`, `RequestIntentNonceCache`, and `ZkpVerifyAccessGate.consumedChallenges` prune **only expired TTL entries** and **never LRU-evict unexpired entries**. If an attacker floods distinct keys to saturate capacity, new entries fail closed (`HTTP 503 REPLAY_CACHE_CAPACITY_EXCEEDED` / `INTENT_CACHE_CAPACITY_EXCEEDED` / `ERR_REPLAY`) while every active unexpired nonce remains protected.
- **Durable Cross-Restart State Persistence (`AEGIS_STATE_DIR`):** `Aegis402FirewallEngine` accepts `stateDir` (wired by default to `.aegis402-state/` in `packages/gateway/src/server.ts`, or `:memory:` for isolated unit tests). Payment replay entries (`replay-cache.json`), intent nonces (`intent-nonces.json`), and consumed ZKP challenges (`zkp-consumed-challenges.json`) persist via atomic sibling temp-file + `fs.renameSync` and reload unexpired entries on startup so process restarts never reopen a replay window.
- **Concurrent Race Protection & Atomic Spend-Cap Rollback:** Synchronous in-flight locking (`BoundedReplayCache.tryAcquire`) blocks `Promise.all` settlement races, and `AgentSpendCircuitBreaker.reserve()` atomically reserves velocity and 24-hour spending slots. If on-chain settlement throws or returns `success: false` (e.g., RPC timeout, sponsor out of CCD, payer insufficient funds), `budgetReservation.release()` and `replayCache.abort()` execute immediately so failed broadcasts never permanently lock out an agent's caps.
- **Per-Request `AEGIS402_INTENT` v1 with Delimiter Rejection:** Static CIS-8 registration proofs become public on-chain and cannot authorize live requests. Every paid call requires a fresh signature over `AEGIS402_INTENT|v1|network|resourcePath|tokenAddress|challengeId|nonce|issuedAt|expiresAt|ownerAccount|payerAccount|payToAccount|asset|amountAtomic|sha256(intentSummary)` verified **before** replay-lock acquisition or budget reservation. Every string field is strictly validated against `/[|\r\n\0]/` (1–256 chars) and Concordium accounts are canonicalized to alias-0 (`INTENT_MALFORMED`, HTTP 400) to eliminate pipe-delimiter field-smuggling ambiguity.

---

## EU AI Act Article 12 Tamper-Evident Hash-Chained Audit Ledger

Every ALLOW and DENY decision is appended to `Article12AuditLedger` (`packages/core/src/audit/article12.ts`), forming a chronological **SHA-256 hash chain** persisted as append-only JSONL (`article12-audit-ledger.jsonl` when `stateDir` is configured):

- **Chain Structure:** Monotonic `seq` (`1, 2, 3, ...`), `prevHash` (`"0".repeat(64)` genesis for `seq === 1`, then prior record's `recordSha256Hex`), and canonical key-sorted SHA-256 `recordSha256Hex` covering `seq`, `prevHash`, and all payload fields.
- **Verification API & Offline CLI:** `verifyArticle12Chain(records)`, `ledger.verifyChain()`, `GET /api/audit/verify`, MCP tool `verify_article12_audit_chain`, and offline CLI `aegis402-cli verify-audit-bundle <file.json|.jsonl>` validate sequence continuity, `prevHash` chaining, and per-record canonical SHA-256 digests—detecting field modifications, deleted records/gaps, reordered records, or genesis tampering. Exported bundles (`GET /api/audit/export`) include `genesisHash`, `headHash`, `chainIntegrity`, and `article12FieldMapping`.

### Regulation (EU) 2024/1689 Article 12 Field Mapping

| EU AI Act Clause | Compliance Requirement | Sealed `Article12AuditRecord` Fields |
|---|---|---|
| **Art. 12(1)** | Automatic lifetime event logging with tamper-evident integrity and ordering | `seq`, `prevHash`, `recordSha256Hex`, `recordId`, `schema`, `regulatoryBasis`, `timestampUtc` |
| **Art. 12(2)(a)** | Identification of anomalous behavior, policy violations, and security risks | `decision` (`ALLOW`/`DENY`), `reasonCode`, `errorCode`, `actionIntent.requestIntent.{status,reasonCode}`, `zkpCompliance.reasonCode` |
| **Art. 12(2)(b)** | Post-market monitoring of inputs, signed actions, and settlement outcomes | `network`, `resourcePath`, `actionIntent.{chain,agentAddress,intentSummary,intentSummarySha256Hex,intentSignatureHex}`, `actionIntent.requestIntent.{nonce,payloadSha256Hex}`, `x402Settlement` |
| **Art. 12(2)(c)** | Operational monitoring and accountable operator attribution | `identityAnchor.{tokenAddress,tokenId,ownerAccount,badgeValid,cis8Namespace,cis8PublicKeyHex}`, `actionIntent.cis8BindingSignatureHex` |
| **Art. 12(3)** | Period of use and reference verification metadata without storing raw PII | `timestampUtc`, `actionIntent.requestIntent.{issuedAtUtc,expiresAtUtc}`, `zkpCompliance.{challengeId,minAgeRequired,valid,proofDigestHex}` |

---

## Concordium Testnet Verification Status

| Verification Surface | Current Status | Evidence / Command |
|---|---|---|
| **Unit, Security, Replay, ZKP, PLT, CLI/API & Hash-Chain Suite** | **Verified (76/76 PASS, 15 files)** | `npm test` (Vitest 3.2.7, verified 2026-12-09) |
| **Live Concordium Testnet Read-Only (gRPC v2 + Hosted MCP)** | **Verified Live (3/3 PASS)** | `npm run test:live` (`tests/liveTestnetRead.test.ts` queries `grpc.testnet.concordium.com:20000` consensus, CIS-8004 `<12802,0>`, CIS-8 `<12801,0>`, dynamically verifies a live Active CIS-8-bound sample badge `#2042` `JyP9Yc4Kb442egVza5atw` + live EVM/Solana CIS-8 canonical bytes signing, and proves fail-closed 404 handling on `#1517`) |
| **3-Wallet Offline Testnet Preflight (CIS-8004 + CIS-8 + CCD & USDR PLT)** | **Verified Offline** | `npm run preflight:testnet` (`scripts/preflight-testnet.ts`) |
| **Live Testnet Dry-Run (gRPC + Live `<12802,0>` Embedded Schema Serialization)** | **Verified Live Read** | `npm run demo:live-testnet -- --dry-run` (serializes 128-byte `CIS-8004.register` payload against live `<12802,0>` embedded schema without broadcasting) |
| **Live Testnet Write Transactions (Mint + Sponsored x402 Settle)** | **Pending Funded 3-Wallet Run** | No `docs/live-testnet-receipt.json` or controlled-wallet CCDExplorer tx hash is committed yet. Run `npm run demo:live-testnet` with 3 funded Testnet `.export` wallets (`owner`, `payer`, `sponsor`) and a hosted `/.well-known/agent-card.json` to broadcast and save a real receipt. |

---

## Workspace Packages

- [`packages/core`](packages/core): Cross-chain CIS-8 signers (`viem` EVM + `node:crypto` Solana Ed25519), Concordium Testnet gRPC v2 client (`@concordium/web-sdk`), hosted Agent Registry MCP client (`network: "testnet"`), hardened ZKP `IdStatementBuilder` gate, `@x402/concordium` V1 sponsored `CCD` + `USDR`/`EURR` PLT gateway engine, fail-closed durable replay caches & spend-cap circuit breakers (`packages/core/src/storage/atomicJsonStore.ts`), offline Testnet preflight validator, 6-attack Breaker Lab harness, and hash-chained EU AI Act Art. 12 ledger.
- [`packages/gateway`](packages/gateway): Express HTTP gateway (`/.well-known/agent-card.json`, `/health`, `/api/verify-badge`, `/api/chain-snapshot`, `/api/protected/alpha-signal`, `/api/facilitator/{supported,verify,settle}`, `/api/breaker/run`, `/api/audit`, `/api/audit/verify`, `/api/audit/export`) with durable `AEGIS_STATE_DIR` persistence, `aegis402-mcp` stdio MCP server (9 tools via `@modelcontextprotocol/sdk`), and CLI (`aegis402-cli`, including offline `verify-audit-bundle`).
- [`packages/web`](packages/web): React 19 + Vite console with direct browser-to-Concordium live Testnet telemetry & CIS-8004/CIS-8 badge verification, clickable CCDExplorer contract links (`<12802,0>` & `<12801,0>`), explicit simulated x402 sandbox badging, 9-rule `@x402/concordium` trace, 6-attack Breaker Lab, and interactive SHA-256 chain verification + Art. 12 JSON export.

---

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

Start the Express gateway (with durable replay & Art. 12 persistence in `.aegis402-state/`, configurable via `AEGIS_STATE_DIR`) and React console locally:

```bash
npm run dev:gateway
npm run dev:web
```

Execute live Concordium Testnet CIS-8004 registration and sponsored x402 settlement (requires three distinct funded Testnet `.export` wallets—`owner`, `payer`, and `sponsor`—satisfying x402 Rules 4 & 9, plus a hosted `AEGIS_AGENT_URI` defaulting to `https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json`):

```bash
# Dry-run: reads live Testnet and validates CIS-8004 register parameter serialization (no broadcast)
npm run demo:live-testnet -- --dry-run

# Live Testnet run (use --register-only to submit only CIS-8004.register, or omit for mint + sponsored 0.01 CCD settle)
CONCORDIUM_OWNER_WALLET_JSON_PATH=/path/to/owner.export \
CONCORDIUM_PAYER_WALLET_JSON_PATH=/path/to/payer.export \
CONCORDIUM_SPONSOR_WALLET_JSON_PATH=/path/to/sponsor.export \
npm run preflight:testnet && npm run demo:live-testnet
```

License: Apache-2.0
