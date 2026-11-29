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
