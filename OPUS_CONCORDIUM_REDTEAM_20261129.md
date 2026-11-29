# Aegis402 red-team pass, 2026-11-29

Scope: x402 payment binding and replay protection (`packages/core/src/x402/securityGuard.ts`, `sponsoredGateway.ts`), the Verify & Access gate (`packages/core/src/zkp/verifyAccess.ts`), the CIS-8 / CIS-8004 identity gates, and the judge-facing README. One bounded pass. Fixes are in this commit, with regressions in `tests/opusRedteam20261129.test.ts`.

Result after the fixes: `npm run typecheck` clean, `npm run build` clean, `npm test` **55/55** across 12 files (this includes the 2 live read-only Testnet tests).

## Fixed

### P0: `wallet-zkp` trusted whatever key the submitter supplied
`verifyPresentation` checked an Ed25519 signature over the bound digest, but `signerPublicKeyHex` came from the same untrusted submission. Nothing tied that key to the holder account or to an identity provider. An attacker could generate a key, claim `provesMinAge: 99` and any residency, sign, and pass. The "bound to the challenge" property held. The "proves an attribute" property did not.

Fix: `ZkpVerifyAccessGate` takes a new option, `resolveTrustedWalletSignerKeys(holderAccount)`. A `wallet-zkp` presentation passes only when its key appears in that list. With no resolver, the default, `wallet-zkp` fails closed with reason `UNTRUSTED_ZKP_SIGNER`. The existing wallet-zkp test now pins its key explicitly.
Follow-up for live use: resolve the holder's on-chain account credential keys (`getAccountInfo`), or verify a real Concordium Web3 ID presentation, and feed that into the resolver.

### P1: CIS-8 proof not tied to the badge owner
Gate 2 checked that the CIS-8 key (namespace and public key) matches the badge's `external_reference`. It never checked that `intentProof.concordiumAccount` is the badge owner, so a proof could name one owner while the request was attributed to another. Fix: a new Gate 2b returns 403 `CIS8_OWNER_MISMATCH` and writes a sealed DENY audit record.

### P1: Concordium account aliases bypassed Rules 4/9 and split the replay key
One Concordium account has up to 2^24 Base58 aliases. They share the first 29 bytes and a single nonce. `sender === payTo`, `sender === sponsor` and `sponsor === payTo` used plain string equality, so an alias passed all three. The `(sender, nonce)` replay key also used the raw string, so one authorization had one cache key per alias. Fix: `canonicalConcordiumAccount()` (alias counter 0) is now used for all three separation rules and for the nonce replay key. If the sponsor or `payTo` address cannot be parsed, the request fails closed.

### P2: the client chose the expiry window
The gateway built its own "authoritative" requirements from `req.paymentPayload.accepted.maxTimeoutSeconds`. A client could stretch the window from 120 s to the SDK cap of 600 s. Fix: `SERVER_MAX_TIMEOUT_SECONDS = 120` is used for both the 402 challenge and settlement.

### Regression tests added (`tests/opusRedteam20261129.test.ts`, 6 tests)
- A forged `wallet-zkp` proof signed with a self-generated key is rejected. The same proof passes only once its key is pinned as a trust anchor.
- A CIS-8 owner substitution is denied, and the audit seal still verifies.
- An inflated `maxTimeoutSeconds` with expiry at now + 500 s returns `expiry_too_far_in_future`.
- An alias of the sender used as `payTo` returns `sender_as_recipient`.
- Two aliases of the same sender produce the same nonce replay key.
- A forged transaction (nonce edited after signing) is rejected with 402, no receipt is issued, and the replay cache is left with no in-flight or settled entries.

Coverage that was already present and still passes: exact replay (409), concurrent `Promise.all` double-spend, expired and too-far expiry, amount underpayment, `payTo` redirection, asset substitution, malformed headers, velocity and daily caps.

## Open (not fixed in this pass)

1. **P1: the intent proof is a static CIS-8 registration signature, not a per-request intent.** `canonicalBytesHex` is the CIS-8 registration message, and that message is public once it is registered on-chain. Anyone can replay it at Gate 1. On the live route the ZKP gate now blocks a full impersonation, because fixtures are rejected and `wallet-zkp` needs a trust anchor. Two problems remain. First, `intentSummary` is logged next to `intentSignatureHex` in the Article 12 record even though the agent never signed it. Second, the per-agent velocity and daily-cap key comes from `intentProof.address`, so a replayer who pays can use up an honest agent's budget. Recommended fix: have the agent sign `AEGIS402_INTENT|v1|network|resourcePath|tokenAddress|challengeId|sha256(intentSummary)` with its CIS-8 key, and verify that on the paid path. This changes the protocol for the web, CLI and MCP clients, so it is out of scope for a bounded pass.
2. **P2: the ZKP challenge is consumed before payment.** If the binding or settlement step then fails, the client needs a new challenge. This fails closed, so it is not exploitable, but it hurts the user experience. Fix: verify with `consumeChallenge: false`, then consume the challenge after the replay lock is acquired.
3. **P2: PLT `decimals` are not checked in the pre-settlement guard.** `decodePltTransferFromPayload` returns `decimals`, but the binding does not compare it. For now this relies on the `@x402/concordium` facilitator and the chain, which read the decimals from `getTokenInfo`. The README says "token ID and decimals" are bound. Either add a guard-level check or reword that line.
4. **Info: the replay cache and circuit breaker live in process memory.** Running several gateway replicas, or restarting one, resets them. On-chain nonce ordering still stops a real double settlement, but the cache's "already settled" answer only holds within one process.

## README / judge walkthrough
- Test counts are updated to 55/55 across 12 files (2026-11-29) in `README.md` and `SUBMISSION_READY.md`.
- The hardening list now covers alias canonicalization, the fixed server window, the wallet-zkp trust anchor and the CIS-8 owner binding.
- The honest disclosures about simulated settlement and the missing live receipt are unchanged. They are still accurate.

## Follow-up (2026-11-29): open P1 #1 closed with a per-request intent signature

**What changed.** The static CIS-8 registration proof now only identifies the key. Every paid request also carries `requestIntent`, an `AEGIS402_INTENT` v1 message signed with that same CIS-8 key:

`AEGIS402_INTENT|v1|network|resourcePath|tokenAddress|challengeId|nonce|issuedAt|expiresAt|ownerAccount|payerAccount|payToAccount|asset|amountAtomic|sha256(intentSummary)`

The message differs a little from the one recommended above. It binds the payer, recipient, asset and amount directly instead of `challengeId` alone. It adds a client nonce and a validity window (at most 300 s, with 30 s of skew). It signs accounts in canonical alias-0 form, and rejects any field that contains the `|` separator, so two field sets can never serialize to the same message.

**Where it is checked.** Gate 4a in `Aegis402FirewallEngine.evaluateProtectedRequest` runs after `validatePaymentAuthorizationBindings` and before the replay lock and `circuitBreaker.reserve`. The checks run in this order: structure, signature against the badge-bound CIS-8 key, context, summary hash, time, payment fields, then nonce consumption. The nonce is consumed only after the signature verifies, so unsigned input cannot burn nonces. Code: `packages/core/src/x402/requestIntent.ts`.

**Art. 12 log.** `intentSignatureHex` now holds only the per-request signature. The static proof moves to `cis8BindingSignatureHex`. Each record adds `intentSummarySha256Hex` and `requestIntent.{status, reasonCode, intentSummarySigned, nonce, issuedAtUtc, expiresAtUtc, payloadSha256Hex}`, so an auditor can see whether the logged summary was actually signed.

**Clients.** The 402 challenge advertises the format under `extensions.aegisRequestIntent`. Added: `aegis402-cli sign-intent-demo`, the MCP tools `build_request_intent_message` and `verify_request_intent_signature`, web console intent evidence, and Breaker Lab attack 6, `replayed-intent-signature`.

**Bug found along the way.** A JSON body without `intentSummary` threw inside the new audit hash. The Express route had no try/catch, so the request hung until the client timed out. Fixed in three places: the hash input is guarded, the route returns 400 for a non-string summary, and an unexpected engine error now returns a fail-closed 500.

**Tests.** `tests/requestIntentP1.test.ts` adds 9 tests: honest EVM and Solana, static-proof-only, a replayed signature plus a reused nonce, a tampered summary, expired/future/over-long windows, the wrong recipient/amount/asset/payer, post-signing edits, a rogue key, the wrong scheme and non-canonical accounts, the budget DoS, and the HTTP route. With Gate 4a disabled, the budget-DoS test's hijacked call settles with HTTP 200. With the gate enabled it gets 403. Full suite: 64/64 across 13 files. Typecheck and build are clean.

**Still open.**
- **P2 #2 (unchanged):** the ZKP challenge is consumed at Gate 3, before Gate 4a. Someone who intercepts an honest request can therefore burn that request's challenge, and the agent has to fetch a new one. They still cannot spend the agent's budget.
- **Info #4:** the intent nonce cache is in process memory, like the replay cache. The 300 s window caps how long a nonce has to be remembered, but several replicas would need a shared store.
