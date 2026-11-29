#!/usr/bin/env node
import {
  Aegis402FirewallEngine,
  buildLocalCis8CanonicalBytesHex,
  ConcordiumChainClient,
  ConcordiumRegistryClient,
  buildRequestIntentMessage,
  buildSponsoredCcdPaymentPayload,
  createMatchedTrustedAgentScenario,
  createEvmAgentIdentity,
  createSolanaAgentIdentity,
  signCis8WithEvmKey,
  signCis8WithSolanaKey,
  verifyCis8ProofLocally,
  type ConcordiumNetworkId,
} from "@aegis402/core";

async function main() {
  const [, , cmd, ...args] = process.argv;
  const network = (process.env.AEGIS_CONCORDIUM_NETWORK ?? "testnet") as ConcordiumNetworkId;

  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(
      [
        "Aegis402 CLI — Cross-Chain Trusted Agent Toolkit (Concordium Testnet)",
        "",
        "Commands:",
        "  check-badge <tokenAddress> [network]    Verify CIS-8004 badge & Agent Card SHA-256",
        "  chain-snapshot [network]                Query live gRPC v2 consensus & CIS-8004/CIS-8 contracts",
        "  sign-dual-demo <concordiumAccount>      Generate & locally verify EVM secp256k1 + Solana Ed25519 CIS-8 proofs",
        "  sign-intent-demo [evm|solana]           Sign a per-request AEGIS402_INTENT v1, settle once, then show the replay is rejected",
        "  breaker-selfcheck                       Verify Aegis402 firewall blocks all 6 adversarial attacks",
      ].join("\n"),
    );
    return;
  }

  if (cmd === "check-badge") {
    const tokenAddress = args[0] ?? "JyP9YMpZiLonUUpnUG9Xc";
    const net = (args[1] ?? network) as ConcordiumNetworkId;
    const client = new ConcordiumRegistryClient({ defaultNetwork: net });
    const report = await client.verifyAgentBadge({ tokenAddress, network: net });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (cmd === "chain-snapshot") {
    const net = (args[0] ?? network) as ConcordiumNetworkId;
    const chain = new ConcordiumChainClient(net);
    console.log(JSON.stringify(await chain.queryLiveChainSnapshot(), null, 2));
    return;
  }

  if (cmd === "sign-dual-demo") {
    const concordiumAccount =
      args[0] ?? "3Jvn2qBdZibreRBkcHLotJJjUMLrNfRkNkEacG9YyUJpy94VYA";
    const evm = createEvmAgentIdentity();
    const sol = createSolanaAgentIdentity();
    const registry = new ConcordiumRegistryClient({ defaultNetwork: network });

    let evmCanon: string;
    let solCanon: string;
    try {
      evmCanon = (
        await registry.buildCis8CanonicalBytes({
          concordiumAccount,
          externalNamespace: "eip155:1",
          externalKeyType: "secp256k1-uncompressed",
          externalPublicKeyHex: evm.publicKeyUncompressedHex,
          proofScheme: "ethereum-personal-sign",
          network,
        })
      ).bytes_hex;
      solCanon = (
        await registry.buildCis8CanonicalBytes({
          concordiumAccount,
          externalNamespace: "solana:mainnet",
          externalKeyType: "ed25519",
          externalPublicKeyHex: sol.publicKeyHex,
          proofScheme: "solana-ed25519",
          network,
        })
      ).bytes_hex;
    } catch {
      evmCanon = buildLocalCis8CanonicalBytesHex({
        concordiumAccount,
        namespace: "eip155:1",
        keyType: "secp256k1-uncompressed",
        publicKeyHex: evm.publicKeyUncompressedHex,
      });
      solCanon = buildLocalCis8CanonicalBytesHex({
        concordiumAccount,
        namespace: "solana:mainnet",
        keyType: "ed25519",
        publicKeyHex: sol.publicKeyHex,
      });
    }

    const evmProof = await signCis8WithEvmKey({
      privateKeyHex: evm.privateKeyHex,
      concordiumAccount,
      canonicalBytesHex: evmCanon,
    });
    const solProof = signCis8WithSolanaKey({
      identity: sol,
      concordiumAccount,
      canonicalBytesHex: solCanon,
    });

    console.log(
      JSON.stringify(
        {
          network,
          concordiumAccount,
          evmProof,
          evmVerifiedLocally: await verifyCis8ProofLocally(evmProof),
          solProof,
          solVerifiedLocally: await verifyCis8ProofLocally(solProof),
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === "sign-intent-demo") {
    const chain = args[0] === "solana" ? "solana" : "evm";
    const harness = await createMatchedTrustedAgentScenario(chain);
    const engine = new Aegis402FirewallEngine({
      network,
      payToAddress: harness.payToAcct,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
    });
    const intentSummary = `CLI ${chain.toUpperCase()} agent buys one alpha signal`;
    const run = async () => {
      const policy = engine.zkpGate.issueChallenge({ minAge: 18 });
      const zkpPresentation = engine.zkpGate.buildDeterministicFixturePresentation({
        policy,
        holderAccount: harness.ownerAcct,
        provesMinAge: 21,
      });
      const paymentPayload = await buildSponsoredCcdPaymentPayload({
        senderAddress: harness.payerAcct.accountAddress,
        senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
        senderNonce: harness.payerAcct.nonce,
        payTo: harness.payToAcct,
        feePayer: harness.sponsorAcct.accountAddress,
        amountMicroCcd: engine.priceMicroCcd,
        network: engine.networkCaip2,
      });
      return { zkpPresentation, paymentPayload };
    };

    const first = await run();
    const requestIntent = await harness.signIntentFor(engine, {
      challengeId: first.zkpPresentation.challengeId,
      intentSummary,
    });
    const base = {
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      intentProof: harness.intentProof,
      intentSummary,
      requestIntent,
      customRecord: harness.validRecord,
      customCardRawText: harness.cardRawText,
    };
    const honest = await engine.evaluateProtectedRequest({ ...base, ...first });
    // Replay: same signed intent, fresh ZKP challenge and a fresh payment.
    const second = await run();
    harness.payerAcct.nonce += 1n;
    const replay = await engine.evaluateProtectedRequest({ ...base, ...second });
    // Tamper: a fresh, valid intent for a new challenge, but the logged summary is swapped.
    const third = await run();
    const tampered = await engine.evaluateProtectedRequest({
      ...base,
      ...third,
      requestIntent: await harness.signIntentFor(engine, {
        challengeId: third.zkpPresentation.challengeId,
        intentSummary,
      }),
      intentSummary: "Tampered summary the agent never signed",
    });

    console.log(
      JSON.stringify(
        {
          network,
          chain,
          signedMessage: buildRequestIntentMessage(requestIntent.fields),
          requestIntent,
          honest: {
            httpStatus: honest.httpStatus,
            reasonCode: honest.reasonCode,
            requestIntentEvidence: honest.auditRecord.actionIntent.requestIntent,
          },
          replay: { httpStatus: replay.httpStatus, reasonCode: replay.reasonCode },
          tamperedSummary: { httpStatus: tampered.httpStatus, reasonCode: tampered.reasonCode },
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === "breaker-selfcheck") {
    const engine = new Aegis402FirewallEngine({ network });
    const { executeBreakerScenario } = await import("@aegis402/core");
    const ids = [
      "rogue-unbound-key",
      "tampered-agent-card",
      "revoked-agent-badge",
      "invalid-zkp-challenge",
      "expired-overamount-x402",
      "replayed-intent-signature",
    ] as const;
    const results = [];
    for (const id of ids) {
      results.push(await executeBreakerScenario(engine, id));
    }
    console.log(JSON.stringify(results, null, 2));
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
