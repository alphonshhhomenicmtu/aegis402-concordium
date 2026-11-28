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
| **CIS-8004 `<12802,0>` Badge & CIS-8 `<12801,0>` Canonical Bytes** | **Read-only public Testnet check** via hosted Concordium Agent Registry MCP (`network: "testnet"`). The live test reads public badge `#1517` (`JyP9YMpZiLonUUpnUG9Xc`, agent URI `erintipiter-pixel/trusted-agent-receipts`). That token is not an Aegis402 mint. | [`mcpClient.ts`](../packages/core/src/registry/mcpClient.ts), [`liveTestnetRead.test.ts`](../tests/liveTestnetRead.test.ts) |
| **Cross-Chain EVM (`secp256k1`) & Solana (`ed25519`) Intent Signing** | **Cryptographically Verified** (`viem` `ethereum-personal-sign` + Node.js `crypto` `solana-ed25519`) | [`crossChainKeys.ts`](../packages/core/src/crypto/crossChainKeys.ts), [`crossChainKeys.test.ts`](../tests/crossChainKeys.test.ts) |
| **Concordium Web3 ID / ZK Attribute Gate (`IdStatementBuilder`)** | **Policy checks use `@concordium/web-sdk`** (`minAge >= 18/21`, ISO-3166 allowlist/OFAC denylist, session/holder freshness binding). `wallet-zkp` validates an Ed25519 signature over the binding digest (challenge, request path, age, and jurisdiction). Full Concordium `verifyIdstatement` wallet presentations are planned for Mainnet. The deterministic verifier fixture is a labeled offline test claim. | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts), [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts) |
| **Gas-Sponsored `@x402/concordium` V1 Settlement (`CCD` + `USDR`/`EURR` PLTs)** | **9-Rule Facilitator + Hardened Guard Verified** (live Testnet BFT script ready; deterministic offline Ed25519 + CBOR `TokenUpdate` facilitator verified in CI) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`sponsoredGateway.ts`](../packages/core/src/x402/sponsoredGateway.ts), [`pltSettlementE2E.test.ts`](../tests/pltSettlementE2E.test.ts) |
| **3-Wallet Testnet Preflight & Turnkey Live Runner** | **Offline Mock-gRPC Preflight Passing** (`owner`, `payer`, `sponsor` `.export` schema + Rule 4/9 topology check prior to live broadcast) | [`preflight-testnet.ts`](../scripts/preflight-testnet.ts), [`run-live-testnet-demo.ts`](../scripts/run-live-testnet-demo.ts), [`preflightValidator.test.ts`](../tests/preflightValidator.test.ts) |
| **Concordium Mainnet (`<10082,0>` / `<10081,0>`) Production Deployment** | **Planned for Grant Phase 1** (not yet deployed on Mainnet) | Section 4 below |

---

## 2. Hardened Protocol Security Invariants & Verifiable Proofs

Every protected request traverses a 5-stage fail-closed pipeline before any sponsor gas signature is attached or API data is released. All rejections emit deterministic machine-readable `errorCode` values and append a SHA-256 sealed `DENY` record to the EU AI Act Article 12 compliance ledger.

| # | Security Invariant | Enforcing Module | Automated Adversarial Proof | Rejection Code |
|---:|---|---|---|---|
| 1 | **Bounded O(1) LRU + TTL Replay Cache & Synchronous In-Flight Mutex** (blocks sequential `(sender, nonce)` / `txDigest` reuse and concurrent `Promise.all` double-spend races) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts) | `ERR_REPLAY` |
| 2 | **Server-Authoritative Payment Binding** (enforces exact `payTo`, atomic `amount`, `feePayer`, `network`, and `CCD` vs CBOR `TokenUpdate` PLT `tokenId`/`decimals`; ignores untrusted client `accepted` claims) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`sponsoredGateway.ts`](../packages/core/src/x402/sponsoredGateway.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts), [`pltSettlementE2E.test.ts`](../tests/pltSettlementE2E.test.ts) | `ERR_PAYMENT_INVALID` |
| 3 | **Strict Transaction Expiry Bounds** (`now < expiry <= now + min(600s, maxTimeoutSeconds)`, safe positive integer check) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts), [`gatewayFirewall.test.ts`](../tests/gatewayFirewall.test.ts) | `ERR_EXPIRED` |
| 4 | **Strict `PAYMENT-SIGNATURE` HTTP Header Parser** (64 KB ceiling, strict Base64/UTF-8 decoding, `__proto__`/`constructor` prototype-pollution block, `x402Version === 2` check) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts), [`app.ts`](../packages/gateway/src/app.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts) | `ERR_MALFORMED_HEADER` |
| 5 | **Per-Agent & Per-Payer Velocity + 24h Rolling Spend Circuit Breakers** (synchronous pre-settlement budget reservation across badge ID and payer wallet) | [`securityGuard.ts`](../packages/core/src/x402/securityGuard.ts) | [`x402SecurityHardening.test.ts`](../tests/x402SecurityHardening.test.ts) | `ERR_CAP_EXCEEDED` |
| 6 | **Age Threshold Enforcement (`>= 18` / `>= 21`)** via `IdStatementBuilder().addMinimumAge()` | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts), [`zkpVerifyAccess.test.ts`](../tests/zkpVerifyAccess.test.ts) | `ERR_UNDERAGE` |
| 7 | **ISO-3166-1 Alpha-2 Sanctions Denylist & Jurisdiction Allowlist** (`addNonMembership` / `addMembership` on `countryOfResidence` and `nationality`, harmonized with `addEUResidency`) | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts) | `ERR_JURISDICTION_BLOCKED` |
| 8 | **Cross-Session & Cross-Holder ZK Proof Freshness Binding** (binds `challengeHex` to `sessionId`, `resourcePath`, `agentAddress`, and CIS-8004 `ownerAccount`) | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts) | `ERR_REPLAY` |
| 9 | **Cryptographic ZKP Digest & Signature Verification** (blocks post-signing attribute mutation and unsigned/forged `wallet-zkp` submissions) | [`verifyAccess.ts`](../packages/core/src/zkp/verifyAccess.ts) | [`zkpPolicyHardening.test.ts`](../tests/zkpPolicyHardening.test.ts) | `ERR_INVALID_PROOF` |
| 10 | **CIS-8004 Badge Active Status, Card SHA-256 & CIS-8 Key Binding** | [`mcpClient.ts`](../packages/core/src/registry/mcpClient.ts) | [`gatewayFirewall.test.ts`](../tests/gatewayFirewall.test.ts) | `ERR_IDENTITY_UNVERIFIED` |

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
    GW->>Fac: 7. Validate server-authoritative bindings + LRU replay lock + spend cap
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
  - Persistent distributed replay cache and rolling spend-cap state backend (Redis + PostgreSQL) replacing single-node memory maps for horizontal scaling across gateway replicas.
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

Reviewers can verify compilation, offline 3-wallet Testnet preflight simulation, live Testnet gRPC/MCP read-only checks, and all **41 unit and adversarial security tests** locally:

```bash
npm install
npm run typecheck
npm run build
npm run preflight:testnet
npm run demo:live-testnet -- --dry-run
npm test
```
