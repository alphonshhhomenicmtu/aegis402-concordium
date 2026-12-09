# Aegis402: Encode Club & Concordium 75M CCD Grants Submission Packet

## 1. Encode Club Portal Copy

- **Project Name**: **Aegis402: Cross-Chain Trusted Agent Firewall & Sponsored x402 Gateway**
- **GitHub Repository**: https://github.com/alphonshhhomenicmtu/aegis402-concordium
- **Live Interactive Demo (GitHub Pages)**: https://alphonshhhomenicmtu.github.io/aegis402-concordium/
- **Technical & Grants Pitch Deck (PDF)**: https://alphonshhhomenicmtu.github.io/aegis402-concordium/aegis402-grants-deck.pdf (`docs/aegis402-grants-deck.pdf`)
- **Grants Milestone & KPI Readiness Annex**: [`docs/GRANTS_MILESTONES.md`](docs/GRANTS_MILESTONES.md)
- **Current narrated demo**: [`demo-video/aegis402-demo-narrated-1080p.mp4`](demo-video/aegis402-demo-narrated-1080p.mp4) (H.264 + AAC, 105.9 s, 5,134,600 bytes, probed 2026-11-27). Public YouTube: https://www.youtube.com/watch?v=muiGNDNXgh8
- **Public narrated demo (YouTube)**: https://www.youtube.com/watch?v=muiGNDNXgh8
- **Earlier public mirror (Google Drive)**: https://drive.google.com/file/d/18gysftszU5nAEPHvOBOJhd3-4cg1SE46/view?usp=sharing
- **Track**: Concordium Trusted Agents Hackathon (3M CCD Prize Pool + 75M CCD Grants Track)
- **Tagline**: Accountable CIS-8004 & CIS-8 Identity, Zero-PII Verify & Access ZKP, and Gas-Sponsored `@x402/concordium` (`CCD` + `USDR`/`EURR` PLT) Settlement for EVM & Solana AI Agents.
- **License**: Apache-2.0

### Short Description (Portal Summary)
Aegis402 upgrades existing Ethereum (`eip155:*` secp256k1) and Solana (`solana:mainnet` Ed25519) AI agents with an accountable Concordium **CIS-8004 (`<12802,0>`)** identity badge, cryptographically bound external keys via **CIS-8 (`<12801,0>`)**, session-bound **Verify & Access** ZKP attribute checks (`IdStatementBuilder` age and ISO-3166 jurisdiction policies), gas-sponsored **`@x402/concordium`** HTTP 402 `CCD` and PLT (`USDR`/`EURR`) settlement, and **EU AI Act Article 12** tamper-evident audit dossiers.

---

## 2. Problem & Solution

### The Problem
1. **Unaccountable Cross-Chain Agents**: Existing EVM and Solana AI agents operate behind anonymous EOA or Ed25519 keys with zero verifiable human or organizational accountability, leaving enterprise APIs and DeFi venues exposed to Sybil abuse and rogue key spoofing.
2. **PII vs. Compliance Tension**: Regulators (including EU AI Act Article 12 and OFAC/sanctions rules) require verifiable compliance and traceability, yet storing raw KYC documents on-chain or inside API gateways creates severe privacy liability.
3. **Gas & Treasury Risk**: Autonomous agents calling pay-per-request APIs need deterministic finality, gas-sponsored micropayments (`CCD` and stablecoin PLTs), replay protection, and automated spend-cap circuit breakers.

### The Aegis402 Solution
Aegis402 places a **fail-closed 5-stage firewall** in front of any HTTP or MCP API:
1. **Cross-Chain Intent Signature**: Agent signs its request with its native EVM (`ethereum-personal-sign`) or Solana (`solana-ed25519`) key.
2. **CIS-8004 `<12802,0>` & CIS-8 `<12801,0>` Verification**: Gateway verifies the active Concordium CIS-2 badge, confirms the external key is bound in CIS-8, and checks the ERC-8004 / A2A Agent Card SHA-256 against on-chain `metadata_hash` (`ERR_IDENTITY_UNVERIFIED`).
3. **Session-Bound Zero-PII Verify & Access ZKP Gate**: Enforces `IdStatementBuilder` attribute policies (`minAge >= 18/21`, ISO-3166 sanctions denylist / allowlist) with single-use session/holder-bound challenge nonces and fail-closed `wallet-zkp` trust-anchor pinning (`ERR_UNDERAGE`, `ERR_JURISDICTION_BLOCKED`, `ERR_REPLAY`, `UNTRUSTED_ZKP_SIGNER`, `ERR_INVALID_PROOF`).
4. **Hardened `@x402/concordium` 9-Rule Settlement (`CCD` + `USDR`/`EURR` PLTs)**: Enforces server-authoritative `payTo`/amount/asset binding, reconciled 120s request windows / 900s replay retention, fail-closed durable TTL replay caches (zero pre-TTL eviction under flood, atomic disk reload across restarts via `AEGIS_STATE_DIR`), strict header & expiry checks (`ERR_MALFORMED_HEADER`, `ERR_EXPIRED`), and per-agent velocity/24h spend-cap circuit breakers with atomic rollback on failed settlement (`ERR_CAP_EXCEEDED`) before sponsoring gas.
5. **EU AI Act Article 12 Hash-Chained Audit Seal**: Every `ALLOW` and `DENY` event appends to a chronological SHA-256 hash chain (`seq`, `prevHash`, `recordSha256Hex`) persisted as append-only JSONL, verifiable live (`GET /api/audit/verify`, Web Console, MCP tool `verify_article12_audit_chain`) and offline (`aegis402-cli verify-audit-bundle`).

---

## 3. Architecture & Technical Traction

```
EVM (secp256k1) / Solana (ed25519) Agent
   │
   ├─► 1. Sign a per-request AEGIS402_INTENT v1 (ethereum-personal-sign / solana-ed25519)
   ├─► 2. Concordium CIS-8004 <12802,0> & CIS-8 <12801,0> Badge + Card SHA-256 Gate
   ├─► 3. Zero-Knowledge Verify & Access Gate (IdStatementBuilder, zero PII retained)
   ├─► 4. Hardened @x402/concordium Facilitator (V1 Sponsored CCD + USDR/EURR PLTs)
   └─► 5. EU AI Act Art. 12 SHA-256 Sealed Audit Record + Interactive 6-Attack Breaker Lab
```

### Testnet reads, 76/76 tests, and what is not on-chain yet
- **Network & Live Contracts Targeted (`ccd:4221332d34e1694168c2a0c0b3fd0f27`)**:
  - CIS-8004 registry contract: `<12802,0>` (https://ccdexplorer.io/testnet/contract/12802/0)
  - CIS-8 external key registry contract: `<12801,0>` (https://ccdexplorer.io/testnet/contract/12801/0)
  - Hosted Aegis402 Agent Card: https://alphonshhhomenicmtu.github.io/aegis402-concordium/.well-known/agent-card.json
  - Live read-only Testnet verification queries `grpc.testnet.concordium.com:20000` consensus (`#51,859,395+`), `<12802,0>` CIS-0 support, `<12801,0>`, dynamically verifies a currently reachable Active CIS-8-bound public sample (`#2042` `JyP9Yc4Kb442egVza5atw`) plus live EVM/Solana CIS-8 canonical bytes signing, and proves fail-closed rejection on `#1517` (`JyP9YMpZiLonUUpnUG9Xc`, whose third-party GitHub card now returns HTTP 404). Public registry samples are not Aegis402-controlled mints.
- **No controlled-wallet settlement receipt yet**: `docs/live-testnet-receipt.json` is absent. There is no `https://ccdexplorer.io/testnet/transaction/<hash>` from a wallet this project controls. The narrated demo video is the console walkthrough cut and does not claim a controlled-wallet Testnet write tx.
- **`npm test` on 2026-12-09**: Vitest 3.2.7, **15 files, 76 passed / 76 (100% PASS)**. Coverage spans live read-only Testnet gRPC + hosted MCP verification (3 tests), per-request `AEGIS402_INTENT v1` anti-hijack/anti-smuggling checks, zero-pre-TTL-eviction flood-proof replay protection, simulated cross-restart durable persistence (`AEGIS_STATE_DIR`), atomic spend-cap rollback on failed settlement, fail-closed `UNTRUSTED_ZKP_SIGNER` trust-anchor pinning, Concordium PLT (`USDR`/`EURR`) CBOR `TokenUpdate` E2E settlement, CIS-8004 `<12802,0>` live schema parameter serialization (`128 bytes`), 3-wallet offline preflight (`npm run preflight:testnet`), `/api/audit/verify`, offline CLI `verify-audit-bundle`, and all 9 MCP tools. `npm run demo:live-testnet -- --dry-run` exits 0 without broadcasting.
- **Commands**:
  ```bash
  npm run typecheck
  npm run build
  npm run preflight:testnet
  npm run demo:live-testnet -- --dry-run
  npm test
  ```

---

## 4. Concordium 75M CCD (~$200k) Grants Track Pitch

Full milestone deliverables, security invariant proofs, and measurable Mainnet KPIs are detailed in [`docs/GRANTS_MILESTONES.md`](docs/GRANTS_MILESTONES.md):

- **Phase 1 (Months 1-2): Mainnet `<10082,0>` / `<10081,0>` and multi-PLT hosted facilitator**:
  Deploy high-availability Aegis402 facilitator on Concordium Mainnet (`ccd:9dd9ca4d19e9393877d2c44b70f89acb`) with distributed Redis/PostgreSQL replay/cap state and sponsored `CCD`, `USDR`, and `EURR` (`TokenUpdate`) micropayments (`>= 99.9%` uptime, `< 12s` p95 finality, `>= 1,000` Mainnet settlements).
- **Phase 2 (Months 3-4): Open-source drop-in SDKs and wallet ZKP connector**:
  Publish `@aegis402/sdk`, `@aegis402/express`, and `aegis402-python` on npm/PyPI plus live CryptoX / Concordium Wallet for Web `requestVerifiablePresentation` integration (`>= 5` production Mainnet A2A/MCP integrators).
- **Phase 3 (Months 5-6): Enterprise EU AI Act Art. 12 Merkle anchoring**:
  Add periodic Mainnet `registerData` Merkle-root anchoring of sealed Article 12 audit dossiers and auditor verification CLI (`>= 10,000` cumulative Mainnet settlements, `>= 3` regulated AI/DeFi design partners).

---

## 5. Demo Assets
- **Live Interactive Demo (GitHub Pages)**: https://alphonshhhomenicmtu.github.io/aegis402-concordium/
- **Grants Milestone & KPI Annex**: `docs/GRANTS_MILESTONES.md`
- **Technical & Grants Deck PDF**: `docs/aegis402-grants-deck.pdf`
- **Current narrated demo**: `demo-video/aegis402-demo-narrated-1080p.mp4` (105.9 s, 5,134,600 bytes). Public YouTube: https://www.youtube.com/watch?v=muiGNDNXgh8
- **Public narrated YouTube**: https://www.youtube.com/watch?v=muiGNDNXgh8
- **Earlier public Drive mirror**: https://drive.google.com/file/d/18gysftszU5nAEPHvOBOJhd3-4cg1SE46/view?usp=sharing
- **On-chain gap**: no CCDExplorer transaction hash for an Aegis402-controlled account yet
- **UI Screenshots**: `docs/screenshots/01-gateway-live-badge.png` through `04-article12-ledger.png`
- **Offline 3-Wallet Preflight Validator**: `scripts/preflight-testnet.ts`
- **Turnkey Live Testnet Script**: `scripts/run-live-testnet-demo.ts`
