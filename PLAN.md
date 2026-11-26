# Concordium Trusted Agents Hackathon — Division A Execution Blueprint

> **Status:** Active Recon & Kickoff Blueprint (`2026-11-26`)
> **Platform / Organizers:** Encode Club × Concordium ([Programme Portal](https://www.encodeclub.com/programmes/concordium-trusted-agents-hackathon) · [Official Announcement](https://www.concordium.com/article/concordium-trusted-agents-hackathon-encode-club))
> **Prize Pool:** **3,000,000 CCD (`3M CCD` ≈ `$7,976` spot ref)** split equally across top 3 (`1M CCD` each for 1st / 2nd / 3rd) + **75,000,000 CCD (`75M CCD` ≈ `$200k` ref)** Grants Program fast-track
> **Deadline:** **Wednesday, December 9, 2026 at 23:59 UTC** (`Thursday, December 10, 2026 at 07:59 UTC+8`) — ~13 days remaining
> **Eligibility:** Free, 100% online, **solo or team**, global builders targeting Ethereum, Solana, or 200+ chains (builds run on free Concordium Testnet CCD; Testnet Identity Provider avoids real-KYC friction during build)

---

## 1. Hackathon Mechanics, Portal & Judging Rubric

### Portal & Submission Requirements
- **Registration & Submission Portal:** Encode Club (`https://www.encodeclub.com/programmes/concordium-trusted-agents-hackathon` — *"Programme has started but you can still apply!"* -> **Sign in to Apply -> Submit from project page**).
- **Support Channels:** Encode Concordium Discord (`https://discord.com/channels/705799923014041651/1557762021792157797`), Concordium Discord (`https://discord.com/invite/GpKGE2hCFx`), Office Hours every **Tuesday & Friday at 15:00 UTC (`23:00 UTC+8`)** through **Dec 8**.
- **Judging Window:** Dec 10–11, 2026 by Encode Club and Concordium engineering/leadership teams.
- **5 Mandatory Deliverables (Platform Locks Strictly at `2026-12-09 23:59 UTC`):**
  1. Clear technical description (architecture + exact Concordium components integrated)
  2. Public source repository (GitHub/GitLab)
  3. Demo video (**`<= 3 minutes`**) showing an end-to-end live flow
  4. **CCDExplorer Testnet Link** (`https://ccdexplorer.io/testnet/...` / `https://testnet.ccdscan.io/...`) proving live on-chain agent registration, contract calls, and settled transactions
  5. Concrete **Path to Production** plan (route from testnet demo to mainnet users — also doubles as the 75M CCD Grant pitch)

### Tracks & Judging Criteria
- **Tracks Structure:** No isolated silos — Encode lists **5 starter directions** ("starting points, not tracks"):
  1. **Cross-Chain Existing Agent:** Add the **Verified by Concordium Badge**, **CIS-8004 / ERC-8004**, **CIS-8**, and **x402** to an existing Ethereum or Solana agent.
  2. **Verified Agent-to-Agent (MCP / A2A):** Register in CIS-8004, host an ERC-8004 + A2A Agent Card, and verify counterparty badges over MCP/A2A prior to interaction.
  3. **Private Verified Users (Verify & Access):** Gate sensitive endpoints via **Concordium ID** ZKPs (e.g., age `>= 18`, jurisdiction checks) with zero PII storage.
  4. **Agentic Commerce (`x402`):** Autonomous agent-to-API/agent payments over HTTP 402 using **V1 Sponsored Transactions** so users/client agents pay in stablecoins/CCD without holding gas tokens.
  5. **EU AI Act Article 12 Accountability:** Tamper-evident execution logs tracing every autonomous action back to a verified human/business owner.
- **Judging Rubric (Transaction Volume Excluded — Test CCD Is Free):**
  1. **Depth of Integration:** Meaningful, non-trivial use of Concordium identity, Agent Registry, and x402 payments.
  2. **Credible Path to Production:** Realistic go-live model, real user wedge, and grant-ready commercial milestones.
  3. **It Works End-to-End:** Live working core flow demonstrable on Testnet without fragile manual workarounds.
  4. **Usefulness:** Solves a high-pain real problem (rogue agent accountability, regulated API/data gating, zero-gas agent payments).

> **Grant Fast-Track Reality Check:** Concordium's `75M CCD` Grants Program pays milestone tranches only to **registered corporate entities** that submit technical + GTM KPIs and ship real usage (protocol-level tokens, sponsored txs, x402, or Verified Badge). Even as a solo hackathon entrant targeting the `3M CCD` prize pool, framing a crisp B2B developer-middleware GTM unlocks post-win grant optionality.

---

## 2. Live Technical Baseline (Verified Against Concordium Docs & Endpoints `2026-11-26`)

### 2.1 Live Contract Coordinates & Endpoints

| Network | CAIP-2 ID | gRPC v2 Endpoint | CIS-8004 Agent Registry | CIS-8 External Key Registry | Live Indexed Agents (`2026-11-26`) |
|---|---|---|---|---|---:|
| **Testnet (Target)** | `ccd:4221332d34e1694168c2a0c0b3fd0f27` | `grpc.testnet.concordium.com:20000` | **`<12802, 0>`** (`0e5747...d3eb`) | **`<12801, 0>`** (`3236c1...9afd`) | `1,518` agents (`7,663` events) |
| Mainnet | `ccd:9dd9ca4d19e9393877d2c44b70f89acb` | `grpc.mainnet.concordium.software:20000` | `<10082, 0>` | `<10081, 0>` | `5,468` agents (`27,872` events) |
| DevNet P-11 | `devnet` | Hosted default on MCP! | `<32, 0>` | `<31, 0>` | `51` agents |

- **Hosted MCP Server (Verified `/healthz` `200 OK`):**
  - JSON-RPC 2.0 MCP: `https://agent-registry-mcp.concordium.com/mcp` (`40` stateless tools; builds sign-ready wire hex + schema JSON; holds **zero** private keys)
  - Public Zero-Auth REST Doors (`CORS *`):
    - `GET https://agent-registry-mcp.concordium.com/v1/check-badge/{id}?network=testnet` (verifies on-chain status + fetches Agent Card + checks SHA-256 `metadata_hash`)
    - `GET https://agent-registry-mcp.concordium.com/v1/get-badge-json/{token_address}?network=testnet`
    - Swagger UI: `/docs` | OpenAPI: `/openapi.json`
  - Public Event Indexer: `https://agent-registry-indexer.concordium.com/agents?network=testnet` & `/cis8/keys?network=testnet`
- **Core Packages (`Node >= 22`, local runtime verified `v24.14.0`):**
  - `@concordium/web-sdk@^12.1.0` (core gRPC v2, account/contract tx signing via `buildBasicAccountSigner`, `IdStatementBuilder` / `verifyIdstatement`, `tokenAddressToBase58` / `tokenAddressFromBase58`)
  - `@x402/concordium@^2.32.0`, `@x402/core@~2.32.0`, `@x402/fetch`, plus `viem` (EVM `secp256k1` `ethereum-personal-sign`) and `@solana/kit` / `tweetnacl` (Solana `ed25519` `solana-ed25519`)
  - `@modelcontextprotocol/sdk@^1.12.1` for agent-native MCP trust verification tools

### 2.2 Critical Integration Gotchas (Discovered During Recon)
1. **MCP Network Default Trap:** Hosted `agent-registry-mcp.concordium.com` defaults to **`devnet`**! Every Hackathon MCP/REST call MUST explicitly pass **`network: "testnet"`** (contracts `<12802,0>` and `<12801,0>`).
2. **`Cis10` Is Broken on Live Registry:** Official `concordium-agent-registry.md` warns that `Cis10` (platform handles) rejects/returns null on live instances — **use `Cis8` crypto-key bindings exclusively** (`eip155:1` / `secp256k1-uncompressed` / `ethereum-personal-sign` and `solana:mainnet` / `ed25519` / `solana-ed25519`).
3. **CIS-2 Transfer Clears Metadata Bindings:** Any CIS-8004 token transfer or revoke wipes `external_reference` and resets `agentWallet` to `None`; our gateway should detect revoked/unbound badges fail-closed!
4. **Testnet Account & Faucet Quirk (Do This Day 1):**
   - Install **Concordium Browser Wallet (Testnet mode)** and generate identities using the built-in **Concordium Testnet Identity Provider (`Testnet IP`, mock attributes — no passport/real KYC required)**.
   - Set DOB far enough in the past (e.g., `1990-01-01`) so `IdStatementBuilder().addMinimumAge(18)` ZKP proofs succeed cleanly.
   - **Claim Testnet CCD (`Activity -> Request CCD`) ONCE per fresh account BEFORE sending any incoming transaction to it** (the faucet rejects accounts that already have tx history). Provision **3 testnet accounts** right away:
     1. `OWNER_ACCT` (accountable human owner holding CIS-8004 Agent NFT & creating CIS-8 bindings)
     2. `PAYER_AGENT_ACCT` (x402 client paying small CCD amounts, optionally initialized with 0 tx after receiving PLT or minimal test CCD)
     3. `FACILITATOR_SPONSOR_ACCT` (x402 fee-sponsoring facilitator account + service `payTo` collector; export raw JSON keyfile from Browser Wallet so server/CLI scripts run purely in software — **no YubiKey needed**, unlike hardware `@ccd-agent-kit/ccd-signer`!).
5. **x402 Facilitator & Custom ZKP Challenge Extension:**
   - `@x402/concordium/exact/facilitator` enforces 9 verification rules (V1 tx, sender match, sponsor match, exact atomic `amount`, `payTo` match, asset type match, expiry `<= 600s`, sender sig verified on-chain, single-op safety) and waits ~10s for ConcordiumBFT finality.
   - Running our own embedded testnet `@x402/concordium/exact/facilitator` eliminates third-party facilitator downtime and guarantees `https://ccdexplorer.io/testnet/transaction/<hash>` links work 24/7 in demos.

---

## 3. Highest-EV Winning Concept: **Aegis402** *(Cross-Chain Agent Trust Firewall, ZKP Gate & EU AI Act Settlement Rail)*

### Why This Beats Generic Single-Primitive Demos
Most teams will ship either a basic NFT mint wrapper OR a minimal HTML age-check page. Judges explicitly reward **cross-chain EVM/Solana adoption + multi-component depth + credible B2B path to production**.

**Aegis402** turns **one codebase** into an end-to-end trust & payment gateway connecting **ALL 5 hackathon directions** directly to **our proven workspace assets**:

### Architecture Overview (`EVM + Solana Agents -> Concordium Identity & x402 Rail`)
1. **Cross-Chain Dual Identity Onboarding (CIS-8 + CIS-8004 + ERC-8004/A2A):**
   - Takes an agent with **BOTH** an EVM wallet (`eip155:1`, `ethereum-personal-sign`) and a Solana wallet (`solana:mainnet`, `ed25519` `solana-ed25519`).
   - Calls live `agent-registry-mcp.concordium.com` (`build_cis8_canonical_bytes` -> cross-chain signs with EVM & Solana keys -> `build_cis8_register` + `build_register` + `build_agent_card` -> `build_set_agent_uri` + `set_agent_wallet_canonical_bytes` -> `build_set_agent_wallet`) on **Concordium Testnet (`<12801,0>` / `<12802,0>`)**.
   - Hosts a live **combined ERC-8004 + A2A v1.0 `.well-known/agent-card.json`** embedded with `https://docs.concordium.com/a2a-extensions/concordium-badge/v1` and SHA-256 `metadata_hash` verifiable via Concordium's `/v1/check-badge/{tokenAddress}?network=testnet`.
2. **Aegis402 Policy Middleware (`verify + gate + sponsored x402`):**
   - An autonomous EVM/Solana agent (demoed with a real autonomous market-intelligence/execution agent modeled on our `hsk-horizon` + `gensyn-delphi` workers) calls a protected **Tiered Research/Execution API** (`/api/v1/alpha-signal` or `/api/v1/regulated-order`).
   - **Step 1 (Mutual Agent Trust Check over MCP):** Before returning a `200` or even settling, the server queries Concordium's Registry + MCP to confirm: (a) Agent Badge is `Active`, (b) `agent-card.json` SHA-256 matches on-chain `metadata_hash`, and (c) requesting EVM/Solana key is cryptographically bound via **CIS-8** (`owner_of_key`).
   - **Step 2 (Zero-Knowledge Compliance Gate — Verify & Access):** For regulated tiers, the `402 Payment Required` challenge includes both `ExactConcordiumScheme` payment instructions (`price` + `extra.feePayer`) AND a cryptographic ZKP `IdStatement` challenge (`IdStatementBuilder().addMinimumAge(18)` / jurisdiction attribute check) verifiable via `@concordium/web-sdk` with zero PII stored.
   - **Step 3 (Gasless Sponsored x402 Settlement):** The client signs a **V1 Sponsored Transaction** (`@x402/concordium/exact/client`) sending atomic `CCD` (sponsor fee paid by our embedded `ExactConcordiumScheme` Facilitator), waits for ~10s ConcordiumBFT finality, and unlocks the response with `PAYMENT-RESPONSE` + live `ccdexplorer.io/testnet/transaction/<hash>` link.
3. **EU AI Act Article 12 Compliance Ledger + Interactive Adversarial Breaker Lab (Judge Multiplier):**
   - Every settled call writes an immutable **Article 12 Audit Bundle** linking: `ActionIntent (EIP-712 / Ed25519)` + `Counterparty Verified Badge (did:ccd / token_address)` + `ZKP Statement Hash` + `x402 Concordium Finality Tx Hash` (exportable as JSON compliance dossier).
   - **1-Click Adversarial Breaker Lab** (reusing our proven `midnight-privacy` & `reactive-omni` UI pattern): Lets judges click live exploit tests against the real verification backend and watch exact fail-closed rejections:
     1. *Rogue Unbound Key* (`CIS-8` lookup missing -> `403 UNVERIFIED_EXTERNAL_KEY`)
     2. *Tampered Agent Card* (`SHA-256 != on-chain metadata_hash` -> `403 CARD_HASH_MISMATCH`)
     3. *Revoked Agent Badge* (`status != Active` -> `403 BADGE_REVOKED`)
     4. *Invalid / Missing ZKP Challenge Proof* -> `403 ZKP_ATTESTATION_FAILED`
     5. *Replay / Over-Amount / Expired x402 Sponsored Payload* -> rejected by Facilitator 9-rule guard (`invalid_exact_concordium_*`)

### Direct Asset Reuse From Existing Workspace (`agent-earn` — Non-`makefun/` Only)

| Capability Needed | Existing Local Source to Reuse / Adapt | Speedup |
|---|---|---|
| TypeScript **MCP Server + CLI Bridge** + Zod tool schemas | `/Users/mac/GENAI/agent-earn/dorahacks/gno-tavern/mcp-server/` (`@modelcontextprotocol/sdk@1.12.1`) | Saves ~1.5 days |
| Fail-closed **EVM EIP-712 Intent Signer & Audit Ledger** | `/Users/mac/GENAI/agent-earn/dorahacks/hsk-horizon/packages/agent/` (`viem`) | Saves ~1 day |
| **ZK Compliance UI + Disclosure Tiers + Breaker Lab UX** | `/Users/mac/GENAI/agent-earn/akindo/midnight-privacy/src/` | Saves ~1 day |
| **Honest Live-vs-Simulated Telemetry + Resilient Client** | `/Users/mac/GENAI/agent-earn/dorahacks/reactive-omni/` & `gensyn-delphi/` | Prevents judge distrust |

---

## 4. Concrete Milestones & Sprint Plan (`Nov 27 – Dec 9, 2026`, Buffer Built In)

> **Target Completion:** **Sunday, Dec 7, 2026** (48-hour safety cushion before `2026-12-09 23:59 UTC` hard lock!).

| Window | Milestone | Concrete Deliverables & Exit Verification |
|---|---|---|
| **Day 0–1 (`Nov 27`)** | **Portal + Testnet Provisioning** | 1. Sign in to Encode Club (`encodeclub.com/programmes/concordium-trusted-agents-hackathon`) & apply/register project.<br>2. Install Concordium Browser Wallet -> switch to **Testnet** -> create **Testnet IDP identity** (`dob <= 2000-01-01`) -> create 3 accounts (`OWNER`, `PAYER_AGENT`, `FACILITATOR_SPONSOR`) -> request Test CCD on each **before** any other tx.<br>3. Export keys to local `.env` (gitignored) and smoke-test `grpc.testnet.concordium.com:20000` + `agent-registry-mcp.concordium.com`. |
| **Day 2–3 (`Nov 28–29`)** | **Live On-Chain Registration & Cross-Chain CIS-8** | 1. Build TypeScript CLI (`packages/registry-cli`) signing **EVM (`viem`)** + **Solana (`ed25519`)** `build_cis8_canonical_bytes` payloads.<br>2. Mint Testnet **CIS-8004 Agent NFT (`<12802,0>`)**, set **CIS-8 bindings (`<12801,0>`)**, host `.well-known/agent-card.json` (ERC-8004 + A2A v1.0 + Badge), pin `metadata_hash`, and pass live `/v1/check-badge/{badge}?network=testnet`.<br>3. Verify agent + CIS-8 links appear on `https://ccdexplorer.io/testnet`. |
| **Day 4–6 (`Nov 30 – Dec 2`)** | **x402 Sponsored Server + ZKP Verify & Access + MCP Gate** | 1. Stand up Express/Fastify backend (`packages/gateway`) embedding `@x402/concordium/exact/server` + `@x402/concordium/exact/facilitator` (Testnet V1 sponsored CCD) + `@x402/concordium/exact/client` demo runner.<br>2. Integrate `@concordium/web-sdk` ZKP `IdStatementBuilder` (`addMinimumAge(18)`) verification & live CIS-8004/CIS-8 MCP policy check before settlement.<br>3. Persist EU AI Act Article 12 JSON audit bundles + build custom `aegis402-mcp` tool server wrapping badge + payment verification. |
| **Day 7–8 (`Dec 3–4`)** | **Web Console, Breaker Lab & Live Testnet E2E Tests** | 1. Build React + Vite console (`apps/web`): Live Agent Passport (`did:ccd` + EVM + Solana links), Guided x402 Sponsored Call + ZKP Flow, EU AI Act Art. 12 Dossier Export, and **5-Attack Adversarial Breaker Lab**.<br>2. Write automated Vitest suite verifying all 5 Breaker Lab rejections + live Testnet x402 round-trip.<br>3. Attend **Friday Dec 4 (15:00 UTC)** or **Tue Dec 8 (15:00 UTC)** Concordium office hours if any Testnet IDP / PLT edge case arises. |
| **Day 9–10 (`Dec 5–7`)** | **Public Deploy, `<= 3 min` Video & Early Submission** | 1. Record crisp **`~2:45` 1080p demo video** showing real Testnet wallet/CLI -> `CCDExplorer` tx finality (~10s) -> cross-chain EVM/Solana check -> Breaker Lab failures -> Art. 12 export.<br>2. Polish `README.md` with exact live `CCDExplorer` URLs + **Path to Production & 75M CCD Grant Roadmap**.<br>3. Submit complete packet on Encode Club **by Dec 7 (`48h` before Dec 9 23:59 UTC cutoff)**. |

---

## 5. Key Risks & Mitigations

| Risk | Probability | Mitigation |
|---|---|---|
| **Testnet Faucet 1-Claim Limit** (fails if account already received a tx) | High | Claim Test CCD via Browser Wallet **first** on all 3 fresh accounts before sending any test transfers. Keep sponsor reserve strictly isolated for gas sponsoring. |
| **`IdStatementBuilder` Browser Wallet UX Friction During Judging** | Medium | Support real CryptoX / Concordium Browser Wallet ZKP proof generation as primary path **plus** a clearly labeled headless deterministic verifier mode + pre-recorded real Testnet proof JSON in Vitest/CI. |
| **No Public USDR/EURR Faucet on Testnet** | High | Set `CCD` (`microCCD`) as default x402 Testnet asset (works identically through V1 Sponsored `ExactConcordiumScheme`), and optionally apply early for a test PLT token or support configurable `PLT` tokenId alongside `CCD`. |
| **Portal Closure / Last-Minute Upload Failure** | Medium | Create Encode Club project shell on Day 1 (`Nov 27`) and target final submission on `Dec 7` (48h ahead of `2026-12-09 23:59 UTC`). |
