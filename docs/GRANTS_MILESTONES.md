# Aegis402: Concordium Grants Milestone & KPI Readiness Annex

**Repository:** https://github.com/alphonshhhomenicmtu/aegis402-concordium  
**Live Interactive Console:** https://alphonshhhomenicmtu.github.io/aegis402-concordium/  
**Technical & Grants Pitch Deck (PDF):** [aegis402-grants-deck.pdf](./aegis402-grants-deck.pdf)  
**Target Programme:** Concordium 75,000,000 CCD Ecosystem Grants Track (following Encode Club Trusted Agents Hackathon)  
**License:** Apache-2.0

---

## 1. Honest Engineering Baseline (Current Release)

Aegis402 is a cross-chain trust firewall, zero-knowledge compliance gate, and gas-sponsored `@x402/concordium` settlement gateway designed for autonomous Ethereum (`eip155:*`) and Solana (`solana:mainnet`) AI agents operating on Concordium.

To ensure full transparency for hackathon judges and the Concordium Grants Committee, the table below separates what is **live on Concordium Testnet today**, what is **deterministically verified offline**, and what is **scoped for Mainnet under the 3-phase grant plan** (zero Mainnet contracts or Mainnet settlements are claimed at this stage):

| Capability Layer | Current Verification Status | Evidence in Repository |
|---|---|---|
| **Concordium Testnet gRPC v2 Consensus & CIS-0 Introspection** | **Live on Testnet** (`grpc.testnet.concordium.com:20000`, CAIP-2 `ccd:4221332d34e1694168c2a0c0b3fd0f27`) | [`chainClient.ts`](../packages/core/src/registry/chainClient.ts), [`liveTestnetRead.test.ts`](../tests/liveTestnetRead.test.ts) |
| **CIS-8004 `<12802,0>` Badge & CIS-8 `<12801,0>` Canonical Bytes** | **Read-only public Testnet check** via hosted Concordium Agent Registry MCP (`network: "testnet"`). Live integration tests dynamically verify an Active CIS-8-bound public Testnet badge (`#2042` `JyP9Yc4Kb442egVza5atw`, `eip155:84532`), sign live CIS-8 canonical bytes with EVM + Solana keys, and verify fail-closed 404 handling on `#1517` (`JyP9YMpZiLonUUpnUG9Xc`). Public registry tokens are not Aegis402 mints. | [`mcpClient.ts`](../packages/core/src/registry/mcpClient.ts), [`liveTestnetRead.test.ts`](../tests/liveTestnetRead.test.ts) |
| **Cross-Chain EVM (`secp256k1`) & Solana (`ed25519`) Intent Signing** | **Cryptographically Verified** (`viem` `ethereum-personal-sign` + Node.js `crypto` `solana-ed25519` for both CIS-8 registration and per-request `AEGIS402_INTENT v1` anti-hijack authorization) | [`crossChainKeys.ts`](../packages/core/src/crypto/crossChainKeys.ts), [`requestIntent.ts`](../packages/core/src/x402/requestIntent.ts), [`requestIntentP1.test.ts`](../tests/requestIntentP1.test.ts) |
| **Concordium Web3 ID / ZK Attribute Gate (`IdStatementBuilder`)** | **Policy checks use `@concordium/web-sdk`** (`minAge >= 18/21`, ISO-3166 allowlist/OFAC denylist, session/holder freshness binding). `wallet-zkp` validates an Ed25519 signature over the binding digest against an operator-pinned trust anchor (`resolveTrustedWalletSignerKeys`) and fails closed with `UNTRUSTED_ZKP_SIGNER` when unconfigured or untrusted. Direct in-process Concordium Bulletproofs wallet proof verification is scoped to Grant Phase 2. The deterministic verifier fixture is a labeled offline test claim rejected on the live route. | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts), [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts), [`opusRedteam20261129.test.ts`](../tests/opusRedteam20261129.test.ts) |
| **Gas-Sponsored `@x402/concordium` V1 Settlement (`CCD` + `USDR`/`EURR` PLTs)** | **9-Rule Facilitator + Hardened Guard Verified** (reconciled 120s window / 900s replay retention, zero pre-TTL eviction, durable atomic JSON disk persistence via `AEGIS_STATE_DIR`, atomic spend-cap rollback on failed settle; deterministic offline Ed25519 + CBOR `TokenUpdate` facilitator verified in CI) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`sponsoredGateway.ts`](../packages/core/src/x402/sponsoredGateway.ts), [`pltSettlementE2E.test.ts`](../tests/pltSettlementE2E.test.ts), [`judgeAuditHardening20261201.test.ts`](../tests/judgeAuditHardening20261201.test.ts) |
| **EU AI Act Article 12 Tamper-Evident Hash-Chained Audit Ledger** | **Cryptographically Verified** (monotonic `seq`, `prevHash`, canonical SHA-256 `recordSha256Hex`, append-only JSONL persistence, `GET /api/audit/verify`, MCP `verify_article12_audit_chain`, offline CLI `verify-audit-bundle`) | [`article12.ts`](../packages/core/src/audit/article12.ts), [`judgeAuditHardening20261201.test.ts`](../tests/judgeAuditHardening20261201.test.ts), [`finalRubricAudit20261209.test.ts`](../tests/finalRubricAudit20261209.test.ts) |
| **3-Wallet Testnet Preflight & Turnkey Live Runner** | **Offline Mock-gRPC Preflight Passing** (`owner`, `payer`, `sponsor` `.export` schema + Rule 4/9 topology check prior to live broadcast) | [`preflight-testnet.ts`](../scripts/preflight-testnet.ts), [`run-live-testnet-demo.ts`](../scripts/run-live-testnet-demo.ts), [`preflightValidator.test.ts`](../tests/preflightValidator.test.ts) |
| **Concordium Mainnet (`<10082,0>` / `<10081,0>`) Production Deployment** | **Planned for Grant Phase 1** (not yet deployed on Mainnet) | Section 4 below |

---

## 2. Hardened Protocol Security Invariants & Verifiable Proofs

Every protected request traverses a 5-stage fail-closed pipeline before any sponsor gas signature is attached or API data is released. All rejections emit deterministic machine-readable `errorCode` values and append a SHA-256 sealed `DENY` record to the EU AI Act Article 12 compliance ledger.

| # | Security Invariant | Enforcing Module | Automated Adversarial Proof | Rejection Code |
|---:|---|---|---|---|
| 1 | **Fail-Closed Durable TTL Replay Cache (Zero Pre-TTL Eviction) & Synchronous In-Flight Mutex** (blocks sequential `(alias0Sender, nonce)` / `txDigest` reuse, concurrent `Promise.all` double-spend races, cache-flood eviction attacks, and cross-restart replay via atomic JSON persistence) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`atomicJsonStore.ts`](../packages/core/src/storage/atomicJsonStore.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts), [`judgeAuditHardening20261201.test.ts`](../tests/judgeAuditHardening20261201.test.ts) | `ERR_REPLAY` / `REPLAY_CACHE_CAPACITY_EXCEEDED` |
| 2 | **Server-Authoritative Payment Binding** (enforces exact `payTo`, atomic `amount`, `feePayer`, `network`, and `CCD` vs CBOR `TokenUpdate` PLT `tokenId`/`decimals`; ignores untrusted client `accepted` claims) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`sponsoredGateway.ts`](../packages/core/src/x402/sponsoredGateway.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts), [`pltSettlementE2E.test.ts`](../tests/pltSettlementE2E.test.ts) | `ERR_PAYMENT_INVALID` |
| 3 | **Reconciled 120s Transaction/Intent/ZKP Expiry Bounds & 900s Replay Retention** (`now < expiry <= now + 120s`, strictly `<= 600s` SDK ceiling, safe positive integer check) | [`constants.ts`](../packages/core/src/constants.ts), [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts), [`judgeAuditHardening20261201.test.ts`](../tests/judgeAuditHardening20261201.test.ts) | `ERR_EXPIRED` |
| 4 | **Strict `PAYMENT-SIGNATURE` HTTP Header Parser** (64 KB ceiling, strict Base64/UTF-8 decoding, `__proto__`/`constructor` prototype-pollution block, `x402Version === 2` check) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`app.ts`](../packages/gateway/src/app.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts) | `ERR_MALFORMED_HEADER` |
| 5 | **Per-Agent & Per-Payer Velocity + 24h Rolling Spend Circuit Breakers with Atomic Rollback** (synchronous pre-settlement reservation across badge ID and payer wallet; immediate `release()` + `abort()` on settlement error) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`sponsoredGateway.ts`](../packages/core/src/x402/sponsoredGateway.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts), [`judgeAuditHardening20261201.test.ts`](../tests/judgeAuditHardening20261201.test.ts) | `ERR_CAP_EXCEEDED` |
| 6 | **Per-Request `AEGIS402_INTENT v1` Anti-Hijack & Anti-Field-Smuggling Gate** (verified before replay lock or budget reservation; rejects pipe/control chars, alias mismatches, wrong payer/amount/summary, and replayed nonces) | [`requestIntent.ts`](../packages/core/src/x402/requestIntent.ts) | [`requestIntentP1.test.ts`](../tests/requestIntentP1.test.ts), [`judgeAuditHardening20261201.test.ts`](../tests/judgeAuditHardening20261201.test.ts) | `ERR_INTENT_INVALID` / `ERR_REPLAY` |
| 7 | **Age Threshold Enforcement (`>= 18` / `>= 21`)** via `IdStatementBuilder().addMinimumAge()` | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts), [`zkpVerifyAccess.test.ts`](../tests/zkpVerifyAccess.test.ts) | `ERR_UNDERAGE` |
| 8 | **ISO-3166-1 Alpha-2 Sanctions Denylist & Jurisdiction Allowlist** (`addNonMembership` / `addMembership` on `countryOfResidence` and `nationality`, harmonized with `addEUResidency`) | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts) | `ERR_JURISDICTION_BLOCKED` |
| 9 | **Cross-Session & Cross-Holder ZK Proof Freshness Binding** (binds `challengeHex` to `sessionId`, `resourcePath`, `agentAddress`, and CIS-8004 `ownerAccount`) | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts) | `ERR_REPLAY` |
| 10 | **Fail-Closed ZKP Trust-Anchor Pinning & Digest Verification** (blocks post-signing attribute mutation, unpinned/forged self-signed `wallet-zkp` signers, and simulated fixtures on live routes) | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts), [`app.ts`](../packages/gateway/src/app.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts), [`opusRedteam20261129.test.ts`](../tests/opusRedteam20261129.test.ts) | `UNTRUSTED_ZKP_SIGNER` / `ERR_INVALID_PROOF` |
| 11 | **CIS-8004 Badge Active Status, Card SHA-256, Owner Binding & CIS-8 Key Verification** (rejects client-forged `customRecord`, tampered cards, revoked badges, and cross-owner CIS-8 spoofing) | [`mcpClient.ts`](../packages/core/src/registry/mcpClient.ts), [`app.ts`](../packages/gateway/src/app.ts) | [`gatewayFirewall.test.ts`](../tests/gatewayFirewall.test.ts), [`p1HttpBadgeTrust.test.ts`](../tests/p1HttpBadgeTrust.test.ts) | `ERR_IDENTITY_UNVERIFIED` |
| 12 | **EU AI Act Article 12 SHA-256 Hash-Chained Audit Ledger** (monotonic `seq`, `prevHash`, canonical SHA-256 `recordSha256Hex`, tamper/gap/reorder detection via HTTP `/api/audit/verify`, MCP, and offline CLI) | [`article12.ts`](../packages/core/src/audit/article12.ts), [`cli.ts`](../packages/gateway/src/cli.ts) | [`judgeAuditHardening20261201.test.ts`](../tests/judgeAuditHardening20261201.test.ts), [`finalRubricAudit20261209.test.ts`](../tests/finalRubricAudit20261209.test.ts) | Tamper Alert (`HTTP 409` / CLI Exit `1`) |

---

## 3. Request Verification & Settlement Architecture

```mermaid
sequenceDiagram
    participant Agent as EVM / Solana AI Agent
    participant GW as Aegis402 Gateway
    participant Reg as Concordium CIS-8004 & CIS-8
    participant ZKP as Verify & Access ZKP Gate
    participant Fac as Hardened x402 Facilitator
    participant BFT as Concordium Node (CCD / PLT)

    Agent->>GW: 1. POST /api/protected/alpha-signal (CIS-8 signed intent)
    GW->>Reg: 2. Verify active CIS-8004 badge + Card SHA-256 + bound CIS-8 pubkey
    GW->>ZKP: 3. Issue session-bound IdStatement challenge (age + ISO-3166 policy)
    GW-->>Agent: 4. HTTP 402 + PAYMENT-REQUIRED (CCD/USDR/EURR + feePayer + ZKP challenge)
    Agent->>GW: 5. Retry with ZKP presentation + Base64 PAYMENT-SIGNATURE (V1 sponsored tx)
    GW->>ZKP: 6. Verify single-use challenge, session binding, age & sanctions policy
    GW->>Fac: 7. Verify AEGIS402_INTENT v1 + server bindings + durable TTL replay lock + spend cap
    Fac->>BFT: 8. Verify 9 rules, attach sponsor sig, submit & await ConcordiumBFT finality
    BFT-->>Fac: 9. Finalized txHash (~10s deterministic finality)
    GW-->>Agent: 10. HTTP 200 OK + PAYMENT-RESPONSE receipt + EU AI Act Art. 12 SHA-256 seal
```

---

## 4. 3-Phase Mainnet Roadmap & Verifiable Grant KPIs

> **Entity & Disbursement Note:** In accordance with Concordium Grants Programme guidelines, grant milestone tranches are structured around verifiable open-source releases, corporate KYC/entity onboarding prior to tranche disbursement, and public on-chain Mainnet adoption metrics.

### Phase 1 (Months 1–2): Mainnet `<10082,0>` / `<10081,0>` Gateway & Multi-PLT Sponsored Facilitator
- **Technical Deliverables:**
  - Production deployment of the Aegis402 gateway and multi-signer high-availability `@x402/concordium` facilitator targeting **Concordium Mainnet** (`ccd:9dd9ca4d19e9393877d2c44b70f89acb`, CIS-8004 `<10082,0>`, CIS-8 `<10081,0>`).
  - Upgrade single-node durable atomic JSON persistence (`AEGIS_STATE_DIR`) to a distributed Redis + PostgreSQL backend for horizontal scaling of replay caches, spend caps, and Article 12 chains across multi-replica gateway clusters.
  - Native Mainnet support for gas-sponsored `CCD`, `USDR`, and `EURR` (`TokenUpdate` CBOR) settlement routes with automated sponsor gas-tank low-balance alerts and Prometheus/OpenTelemetry metrics.
  - Independent security audit of replay locks, facilitator sponsor key isolation (HSM/KMS signer adapter), and ZKP verifier bindings.
- **Verifiable Exit KPIs:**
  - `>= 99.9%` hosted Mainnet facilitator availability across a continuous 30-day burn-in window.
  - `< 12s` p95 end-to-end HTTP 402 ConcordiumBFT settlement latency.
  - `>= 25` distinct EVM/Solana external agent keys bound on Mainnet CIS-8 `<10081,0>` and CIS-8004 `<10082,0>`.
  - `>= 1,000` Mainnet sponsored x402 transactions settled and publicly verifiable on `ccdexplorer.io/mainnet`.

### Phase 2 (Months 3–4): Open-Source Middleware SDKs & Live Browser/CLI Wallet ZKP Bridge
- **Technical Deliverables:**
  - Publish `@aegis402/sdk`, `@aegis402/express`, and `aegis402-python` (FastAPI + MCP server middleware) under Apache-2.0 so any API or MCP tool provider can enforce CIS-8004 + Verify & Access + x402 PLT settlement in under 10 lines of configuration.
  - Ship end-to-end CryptoX and Concordium Wallet for Web `requestVerifiablePresentation` connector for live Mainnet Identity Provider credentials alongside headless delegated agent session tokens.
  - Turnkey starter templates for LangGraph, ElizaOS, Coinbase AgentKit (EVM), and Solana Agent Kit integrations.
- **Verifiable Exit KPIs:**
  - `>= 5` external A2A/MCP API providers or AI agent teams running Aegis402 middleware in production on Concordium Mainnet.
  - `>= 500` monthly package downloads across npm and PyPI with full API documentation and reproducible CI integration suites.
  - `0` unresolved High/Critical findings across static analysis and adversarial fuzzing suites.

### Phase 3 (Months 5–6): EU AI Act Article 12 On-Chain Merkle Anchoring & Enterprise Policy Studio
- **Technical Deliverables:**
  - Periodic Merkle-root batch anchoring of SHA-256 sealed Article 12 audit dossiers onto Concordium Mainnet via `Transaction.registerData`, producing compact cryptographic inclusion proofs (`aegis402-cli verify-anchor <recordId>`) for external regulators and enterprise compliance teams without exposing user PII on-chain.
  - Multi-tenant policy management console supporting per-endpoint ISO-3166 jurisdiction rules, age floors, PLT fee schedules, and real-time circuit-breaker webhook notifications.
- **Verifiable Exit KPIs:**
  - `>= 10,000` cumulative Mainnet sponsored x402 (`CCD` + PLT) settlements processed through Aegis402 gateways.
  - `>= 3` regulated European AI, DeFi, or institutional data providers anchoring live Article 12 Merkle roots on Concordium Mainnet.
  - Published open-source compliance verification whitepaper and latency/cost benchmark report.

---

## 5. Reproducible Evaluator Verification Commands

Reviewers can verify compilation, offline 3-wallet Testnet preflight simulation, live Testnet gRPC/MCP read-only checks, and all **76 unit, live-read, and adversarial security tests across 15 files** locally:

```bash
npm install
npm run typecheck
npm run build
npm run preflight:testnet
npm run demo:live-testnet -- --dry-run
npm test
```
