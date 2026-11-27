# Aegis402 Demo Narration Script (105.9s / 1080p walkthrough)

The file this script matches is `demo-video/aegis402-demo-narrated-1080p.mp4` (H.264 + AAC, 105.9 s, 5,134,600 bytes). `npm test` on 2026-11-27 is 41/41. Two of those tests only read public badge `#1517`. This cut does not show a CCDExplorer transaction from a wallet this repo controls.

1. **[00:00 - 00:04] Intro**:
   "Aegis402 upgrades existing Ethereum and Solana AI agents with accountable Concordium identity, zero-PII Verify and Access checks, gas-sponsored x402 CCD settlement, and EU AI Act Article 12 audit trails."

2. **[00:04 - 00:11] Testnet read and CIS-8 passport**:
   "On Concordium Testnet, Aegis402 queries live gRPC v2 consensus and checks CIS-8004 contract `<12802,0>`, CIS-8 contract `<12801,0>`, and the Agent Card SHA-256 digest against on-chain metadata. The badge on screen in this cut is public registry sample `#1517`. It is not an Aegis402 registration."

3. **[00:11 - 00:19] Verify and Access ZKP plus @x402/concordium**:
   "When an agent requests a protected resource, it answers a zero-knowledge `IdStatementBuilder` age check without revealing PII, and the console shows atomic CCD through the 9-rule `@x402/concordium` V1 sponsored facilitator. This walkthrough does not broadcast a settlement."

4. **[00:19 - 00:27] Adversarial Breaker Lab (5/5 fail-closed)**:
   "The built-in Breaker Lab fires five scripted cases: rogue unbound keys, tampered Agent Cards, revoked badges, underage ZKP proofs, and expired x402 payloads. All five are blocked. The suite that locks this behavior is part of the 41 passing Vitest tests."

5. **[00:27 - 00:34] EU AI Act Article 12 ledger**:
   "Every ALLOW and DENY decision is sealed with SHA-256 under Regulation (EU) 2024/1689 Article 12 and exported as a tamper-evident compliance dossier."

6. **[00:34 - 00:39] Outro**:
   "Aegis402 is open source under Apache-2.0. A CCDExplorer receipt for our own register and sponsored settlement is still outstanding."
