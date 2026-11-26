# Aegis402 — Encode Club & Concordium 75M CCD Grants Submission Packet

## 1. Encode Club Portal Copy

- **Project Name**: **Aegis402 — Cross-Chain Trusted Agent Firewall & Sponsored x402 Gateway**
- **GitHub Repository**: https://github.com/alphonshhhomenicmtu/aegis402-concordium
- **Live Interactive Demo (GitHub Pages)**: https://alphonshhhomenicmtu.github.io/aegis402-concordium/
- **Technical & Grants Pitch Deck (PDF)**: https://alphonshhhomenicmtu.github.io/aegis402-concordium/aegis402-grants-deck.pdf (`docs/aegis402-grants-deck.pdf`)
- **1080p Demo Video (YouTube)**: https://www.youtube.com/watch?v=0UTSsZeiQyw
- **1080p Demo Video Mirror (Google Drive)**: https://drive.google.com/file/d/18gysftszU5nAEPHvOBOJhd3-4cg1SE46/view?usp=sharing
- **Track**: Concordium Trusted Agents Hackathon (3M CCD Prize Pool + 75M CCD Grants Track)
- **Tagline**: Accountable CIS-8004 & CIS-8 Identity, Zero-PII Verify & Access ZKP, and Gas-Sponsored `@x402/concordium` Settlement for EVM & Solana AI Agents.
- **License**: Apache-2.0

### Short Description (Portal Summary)
Aegis402 upgrades existing Ethereum (`eip155:*` secp256k1) and Solana (`solana:mainnet` Ed25519) AI agents with an accountable Concordium **CIS-8004 (`<12802,0>`)** identity badge, cryptographically bound external keys via **CIS-8 (`<12801,0>`)**, privacy-preserving **Verify & Access** ZKP attribute checks (`IdStatementBuilder`), gas-sponsored **`@x402/concordium`** HTTP 402 CCD settlement, and **EU AI Act Article 12** tamper-evident audit dossiers.

---

## 2. Problem & Solution

### The Problem
1. **Unaccountable Cross-Chain Agents**: Existing EVM and Solana AI agents operate behind anonymous EOA or Ed25519 keys with zero verifiable human/organizational accountability, making enterprise APIs and DeFi protocols vulnerable to Sybil abuse and rogue key spoofing.
2. **PII vs. Compliance Tension**: Regulators (including EU AI Act Article 12) require verifiable compliance and traceability, yet storing raw KYC documents on-chain or in API gateways creates massive privacy liability.
3. **Gas & UX Friction**: Autonomous agents calling pay-per-request APIs need deterministic finality and gas-sponsored micropayments without managing multi-chain gas reserves.

### The Aegis402 Solution
Aegis402 places a **fail-closed 5-stage firewall** in front of any HTTP/MCP API:
1. **Cross-Chain Intent Signature**: Agent signs its request with its native EVM (`ethereum-personal-sign`) or Solana (`solana-ed25519`) key.
2. **CIS-8004 `<12802,0>` & CIS-8 `<12801,0>` Verification**: Gateway verifies the active Concordium CIS-2 badge, confirms the external key is bound in CIS-8, and checks the ERC-8004 / A2A Agent Card SHA-256 against on-chain `metadata_hash`.
3. **Zero-PII Verify & Access ZKP Gate**: Enforces `IdStatementBuilder` attribute policies (e.g., `minAge >= 18`) with single-use challenge nonces—zero PII retained.
4. **Sponsored `@x402/concordium` 9-Rule Settlement**: Uses `ExactConcordiumScheme` to verify all 9 V1 sponsored transaction rules and settle atomic `CCD` with ConcordiumBFT ~10s finality.
5. **EU AI Act Article 12 Audit Seal**: Every `ALLOW` and `DENY` event is SHA-256 sealed and exportable as a compliance bundle.

---

## 3. Architecture & Technical Traction

```
EVM (secp256k1) / Solana (ed25519) Agent
   │
   ├─► 1. Sign Intent (ethereum-personal-sign / solana-ed25519)
   ├─► 2. Concordium CIS-8004 <12802,0> & CIS-8 <12801,0> Badge + Card SHA-256 Gate
   ├─► 3. Zero-Knowledge Verify & Access Gate (IdStatementBuilder, zero PII retained)
   ├─► 4. @x402/concordium ExactConcordiumScheme 9-Rule Facilitator (V1 Sponsored CCD)
   └─► 5. EU AI Act Art. 12 SHA-256 Sealed Audit Record + Interactive 5-Attack Breaker Lab
```

### Live Testnet Verification & Proofs
- **Concordium Testnet (`ccd:4221332d34e1694168c2a0c0b3fd0f27`)**:
  - CIS-8004 Registry Contract: `<12802,0>`
  - CIS-8 Cross-Chain Key Contract: `<12801,0>`
  - Live Verified Agent Badge: `#1517` (`JyP9YMpZiLonUUpnUG9Xc`)
- **Adversarial Breaker Lab (5/5 Fail-Closed, 0 Bypasses)**:
  1. Rogue Unbound EVM/Solana Key -> `HTTP 403 UNVERIFIED_EXTERNAL_KEY`
  2. Tampered Agent Card JSON -> `HTTP 403 CARD_HASH_MISMATCH`
  3. Revoked CIS-8004 Badge -> `HTTP 403 BADGE_REVOKED`
  4. Underage / Replayed ZKP Challenge -> `HTTP 403 MIN_AGE_NOT_MET`
  5. Expired / Tampered x402 Payload -> `HTTP 402 transaction_expired`
- **Reproducible Verification**:
  ```bash
  npm run typecheck
  npm run build
  npm test
  npm run demo:live-testnet -- --dry-run
  ```

---

## 4. Concordium 75M CCD (~$200k) Grants Track Pitch

Aegis402 is designed as foundational **Agentic Trust & Compliance Middleware** for the Concordium ecosystem:

- **Milestone 1 (Months 1–2) — Mainnet `<10082,0>` / `<10081,0>` & Hosted Facilitator**:
  Deploy production Aegis402 x402 fee-sponsoring facilitator on Concordium Mainnet, supporting both `CCD` and `USDR` (`cis2-token`) sponsored micropayments for A2A/MCP API providers.
- **Milestone 2 (Months 3–4) — Drop-In SDK & MCP Middleware**:
  Publish `@aegis402/sdk` and `@aegis402/express` on npm so any TypeScript, Python, or Rust MCP server can enable CIS-8004 + Verify & Access + x402 gating in 5 lines of code.
- **Milestone 3 (Months 5–6) — Enterprise EU AI Act Art. 12 Dashboard & Anchor**:
  Add periodic Merkle-root anchoring of Article 12 audit dossiers onto Concordium Mainnet, giving regulated European AI deployments cryptographic proof of compliance.

---

## 5. Demo Assets
- **Live Interactive Demo (GitHub Pages)**: https://alphonshhhomenicmtu.github.io/aegis402-concordium/
- **1080p Demo Video (YouTube, Public)**: https://www.youtube.com/watch?v=0UTSsZeiQyw (`https://youtu.be/0UTSsZeiQyw`)
- **1080p Demo Video Mirror (Google Drive)**: https://drive.google.com/file/d/18gysftszU5nAEPHvOBOJhd3-4cg1SE46/view?usp=sharing
- **UI Screenshots**: `docs/screenshots/01-gateway-live-badge.png` through `04-article12-ledger.png`
- **Local Video Source**: `demo-video/aegis402-demo-1080p.mp4` (rendered via `python3 demo-video/render_video.py`)
- **Turnkey Live Testnet Script**: `scripts/run-live-testnet-demo.ts`
