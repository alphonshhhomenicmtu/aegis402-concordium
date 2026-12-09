import crypto from "node:crypto";
import express from "express";
import {
  Aegis402FirewallEngine,
  ARTICLE12_FIELD_MAPPING,
  buildArticle12AuditRecord,
  buildLocalCis8CanonicalBytesHex,
  buildSponsoredCcdPaymentPayload,
  CONCORDIUM_BADGE_EXTENSION_URI,
  CONCORDIUM_NETWORKS,
  CONCORDIUM_TESTNET_EXPLORER_CONTRACTS,
  ConcordiumChainClient,
  ConcordiumRegistryClient,
  createMatchedTrustedAgentScenario,
  DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE,
  executeBreakerScenario,
  parsePaymentSignatureHeader,
  signCis8WithEvmKey,
  signCis8WithSolanaKey,
  type BreakerAttackId,
  type ProtectedGatewayRequest,
  type RawAgentRecord,
} from "@aegis402/core";
import type { PaymentPayload, PaymentRequirements } from "@x402/core/types";

export interface MockRegistryBadge {
  record: RawAgentRecord;
  cardRawText: string;
}

export interface GatewayAppDeps {
  engine?: Aegis402FirewallEngine;
  chainClient?: ConcordiumChainClient;
  /** Test-only. A client customRecord is used only when it matches this registry entry. */
  mockRegistry?: ReadonlyMap<string, MockRegistryBadge> | Record<string, MockRegistryBadge>;
  /** Test-only. The live route rejects simulated fixture presentations unless this is set. */
  allowSimulatedZkpFixtures?: boolean;
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((item) => stableJson(item)).join(",")}]`;
  if (value && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    return `{${Object.keys(obj)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableJson(obj[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function lookupMockBadge(
  registry: GatewayAppDeps["mockRegistry"],
  tokenAddress: string,
): MockRegistryBadge | undefined {
  if (!registry) return undefined;
  if (registry instanceof Map) return registry.get(tokenAddress);
  return (registry as Record<string, MockRegistryBadge>)[tokenAddress];
}

export function createAegisGatewayApp(deps: GatewayAppDeps = {}) {
  const engine = deps.engine ?? new Aegis402FirewallEngine({ network: "testnet" });
  const registry = engine.registryClient;
  const chainClient = deps.chainClient ?? new ConcordiumChainClient(engine.network);

  const app = express();
  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req, res) => {
    const chainIntegrity = engine.auditLedger.verifyChain();
    res.json({
      ok: true,
      service: "aegis402-gateway",
      network: engine.network,
      caip2: engine.networkCaip2,
      settlementMode: engine.settlementMode,
      cis8004: CONCORDIUM_NETWORKS[engine.network].cis8004Contract,
      cis8: CONCORDIUM_NETWORKS[engine.network].cis8Contract,
      explorerContracts: CONCORDIUM_TESTNET_EXPLORER_CONTRACTS,
      feePayer: engine.feePayerAddress,
      auditChainValid: chainIntegrity.valid,
      auditRecordCount: engine.auditLedger.size,
    });
  });

  app.get("/.well-known/agent-card.json", (_req, res) => {
    const cfg = CONCORDIUM_NETWORKS[engine.network];
    const card = {
      name: "Aegis402 Trusted Gateway",
      description:
        "Accountable cross-chain AI Agent firewall enforcing CIS-8004 badges, CIS-8 external keys, ZKP Verify & Access, and sponsored @x402/concordium payments.",
      url: "http://localhost:4040/.well-known/agent-card.json",
      version: "1.0.0",
      x402Support: true,
      active: true,
      defaultInputModes: ["application/json"],
      defaultOutputModes: ["application/json"],
      skills: [
        {
          id: "aegis402-badge-gate",
          name: "Cross-Chain Agent Trust Firewall",
          description: "Validates CIS-8004, CIS-8 EVM/Solana signatures, ZKP age checks, and sponsored CCD settlement.",
          tags: ["cis-8004", "cis-8", "x402", "zkp", "eu-ai-act"],
        },
      ],
      capabilities: {
        streaming: false,
        pushNotifications: false,
        extensions: [
          {
            uri: CONCORDIUM_BADGE_EXTENSION_URI,
            description: "Verified by Concordium badge extension",
            required: false,
            params: {
              tokenAddress: `${cfg.caip2}/cis-2:${DEFAULT_PUBLIC_TESTNET_SAMPLE_BADGE}`,
              contracts: {
                cis8004: `${cfg.caip2}:${cfg.cis8004Contract.index}.${cfg.cis8004Contract.subindex}`,
                cis8: `${cfg.caip2}:${cfg.cis8Contract.index}.${cfg.cis8Contract.subindex}`,
              },
            },
          },
        ],
      },
    };
    const raw = JSON.stringify(card, null, 2);
    const sha256Hex = crypto.createHash("sha256").update(raw, "utf8").digest("hex");
    res.setHeader("x-aegis402-card-sha256", sha256Hex);
    res.type("application/json").send(raw);
  });

  app.get("/api/verify-badge", async (req, res) => {
    const tokenAddress = String(req.query.tokenAddress ?? "").trim();
    const network = (String(req.query.network ?? engine.network).trim() || engine.network) as
      | "testnet"
      | "mainnet"
      | "devnet";
    if (!tokenAddress) {
      res.status(400).json({ error: "tokenAddress query parameter is required" });
      return;
    }
    try {
      const report = await registry.verifyAgentBadge({ tokenAddress, network });
      res.json(report);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.get("/api/chain-snapshot", async (_req, res) => {
    try {
      const snapshot = await chainClient.queryLiveChainSnapshot();
      res.json(snapshot);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  app.post("/api/zkp/challenge", (req, res) => {
    const minAge = typeof req.body?.minAge === "number" ? req.body.minAge : 18;
    const requireEuResidency = Boolean(req.body?.requireEuResidency);
    const allowedJurisdictions = Array.isArray(req.body?.allowedJurisdictions)
      ? (req.body.allowedJurisdictions as string[])
      : undefined;
    const blockedJurisdictions = Array.isArray(req.body?.blockedJurisdictions)
      ? (req.body.blockedJurisdictions as string[])
      : undefined;
    const enforceSanctionsDenylist = Boolean(req.body?.enforceSanctionsDenylist);
    try {
      const policy = engine.zkpGate.issueChallenge({
        minAge,
        requireEuResidency,
        allowedJurisdictions,
        blockedJurisdictions,
        enforceSanctionsDenylist,
      });
      res.json(policy);
    } catch (err) {
      res.status(400).json({
        ok: false,
        errorCode: "ERR_INVALID_PROOF",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  // Standard x402 resource discovery on GET without headers -> 402 Payment Required
  app.get("/api/protected/alpha-signal", async (_req, res) => {
    const challenge = await engine.issue402Challenge({ minAge: 18 });
    res.setHeader(
      "PAYMENT-REQUIRED",
      Buffer.from(JSON.stringify(challenge), "utf8").toString("base64"),
    );
    res.status(402).json({
      ok: false,
      reasonCode: "PAYMENT_AND_ZKP_REQUIRED",
      errorCode: "ERR_PAYMENT_REQUIRED",
      ...challenge,
    });
  });

  app.post("/api/protected/alpha-signal", async (req, res) => {
    const body = (req.body ?? {}) as ProtectedGatewayRequest;
    const rawHeader = req.headers["payment-signature"] ?? req.headers["x-payment"];
    let headerPayload: PaymentPayload | undefined;

    if (rawHeader !== undefined) {
      const parsedHeader = parsePaymentSignatureHeader(
        Array.isArray(rawHeader) ? rawHeader[0] : rawHeader,
      );
      if (!parsedHeader.ok) {
        const auditRecord = engine.auditLedger.append(
          buildArticle12AuditRecord({
            decision: "DENY",
            reasonCode: "ERR_MALFORMED_HEADER",
            errorCode: "ERR_MALFORMED_HEADER",
            network: engine.network,
            resourcePath: "/api/protected/alpha-signal",
            chain: body?.intentProof?.chain ?? "evm",
            agentAddress: body?.intentProof?.address ?? "unknown",
            intentSummary: body?.intentSummary ?? "Malformed PAYMENT-SIGNATURE header rejected",
            tokenAddress: body?.tokenAddress ?? "unknown",
            badgeValid: false,
            challengeId: body?.zkpPresentation?.challengeId ?? "none",
            minAgeRequired: typeof body?.minAge === "number" ? body.minAge : 18,
            zkpValid: false,
            zkpReasonCode: "SKIPPED",
            x402Settlement: null,
          }),
        );
        res.status(parsedHeader.httpStatus ?? 400).json({
          ok: false,
          httpStatus: parsedHeader.httpStatus ?? 400,
          reasonCode: "ERR_MALFORMED_HEADER",
          errorCode: "ERR_MALFORMED_HEADER",
          detail: parsedHeader.detail,
          auditRecordId: auditRecord.recordId,
        });
        return;
      }
      headerPayload = parsedHeader.payload;
    }

    if (body?.intentSummary !== undefined && typeof body.intentSummary !== "string") {
      res.status(400).json({
        ok: false,
        reasonCode: "INVALID_REQUEST",
        errorCode: "ERR_MALFORMED_HEADER",
        error: "intentSummary must be a string",
      });
      return;
    }

    if (!body?.tokenAddress || !body?.intentProof) {
      res.status(400).json({
        ok: false,
        reasonCode: "INVALID_REQUEST",
        errorCode: "ERR_MALFORMED_HEADER",
        error: "tokenAddress and intentProof are required",
      });
      return;
    }

    const clientRecord = body.customRecord;
    const clientCard = body.customCardRawText;
    let trustedRecord: RawAgentRecord | null | undefined;
    let trustedCard: string | null | undefined;
    if (clientRecord !== undefined || clientCard !== undefined) {
      const registered = lookupMockBadge(deps.mockRegistry, body.tokenAddress);
      const matches =
        registered !== undefined &&
        clientRecord !== undefined &&
        clientRecord !== null &&
        clientCard !== undefined &&
        clientCard !== null &&
        stableJson(clientRecord) === stableJson(registered.record) &&
        clientCard === registered.cardRawText;
      if (!matches) {
        res.status(403).json({
          ok: false,
          httpStatus: 403,
          reasonCode: "UNTRUSTED_CLIENT_BADGE",
          errorCode: "ERR_IDENTITY_UNVERIFIED",
          detail:
            "Client-supplied CIS-8004 customRecord was rejected. This route reads the badge from Concordium Testnet unless a test registry has the same record.",
        });
        return;
      }
      trustedRecord = registered.record;
      trustedCard = registered.cardRawText;
    }

    if (
      body.zkpPresentation?.mode === "deterministic-verifier-fixture" &&
      !deps.allowSimulatedZkpFixtures
    ) {
      res.status(403).json({
        ok: false,
        httpStatus: 403,
        reasonCode: "ERR_INVALID_PROOF",
        errorCode: "ERR_INVALID_PROOF",
        detail:
          "Simulated fixture ZKP presentations are not accepted on the live verification route.",
      });
      return;
    }

    let decision: Awaited<ReturnType<typeof engine.evaluateProtectedRequest>>;
    try {
      decision = await engine.evaluateProtectedRequest({
        ...body,
        intentSummary: body.intentSummary ?? "",
        customRecord: trustedRecord,
        customCardRawText: trustedCard,
        paymentPayload: body.paymentPayload ?? headerPayload,
        sessionId:
          body.sessionId ??
          (typeof req.headers["x-aegis-session-id"] === "string"
            ? req.headers["x-aegis-session-id"]
            : undefined),
        resourcePath: "/api/protected/alpha-signal",
      });
    } catch (err) {
      // Fail closed: an unexpected error never falls through to the resource.
      res.status(500).json({
        ok: false,
        httpStatus: 500,
        reasonCode: "GATEWAY_INTERNAL_ERROR",
        errorCode: "ERR_PAYMENT_INVALID",
        detail: err instanceof Error ? err.message : String(err),
      });
      return;
    }
    if (decision.paymentRequired) {
      res.setHeader(
        "PAYMENT-REQUIRED",
        Buffer.from(JSON.stringify(decision.paymentRequired), "utf8").toString("base64"),
      );
    }
    if (decision.paymentReceipt?.settled) {
      res.setHeader(
        "PAYMENT-RESPONSE",
        Buffer.from(JSON.stringify(decision.paymentReceipt), "utf8").toString("base64"),
      );
    }
    res.status(decision.httpStatus).json({
      ok: decision.ok,
      httpStatus: decision.httpStatus,
      reasonCode: decision.reasonCode,
      errorCode: decision.errorCode,
      detail: decision.detail,
      badgeReport: decision.badgeReport,
      payment: decision.paymentReceipt,
      paymentRequired: decision.paymentRequired,
      data: decision.resourceData,
      auditRecordId: decision.auditRecord.recordId,
    });
  });

  // Guided demo endpoint for UI: inspects real Testnet badge (or matched scenario), runs ZKP + sponsored x402 flow
  app.post("/api/demo/sponsored-call", async (req, res) => {
    const requestedBadge = String(req.body?.tokenAddress ?? "").trim();
    const chain = req.body?.chain === "solana" ? "solana" : "evm";
    const minAge = typeof req.body?.minAge === "number" ? req.body.minAge : 18;

    const harness = await createMatchedTrustedAgentScenario(chain);
    const localEngine = new Aegis402FirewallEngine({
      network: engine.network,
      payToAddress: harness.payToAcct,
      offlineFacilitatorSigner: harness.offlineFacilitatorSigner,
      zkpGate: engine.zkpGate,
      auditLedger: engine.auditLedger,
    });

    // If caller asked for a live Testnet badge other than dummy, inspect it on Testnet too
    let liveTestnetInspection = null;
    if (requestedBadge && requestedBadge !== harness.tokenAddress) {
      try {
        liveTestnetInspection = await registry.verifyAgentBadge({
          tokenAddress: requestedBadge,
          network: engine.network,
        });
      } catch {
        liveTestnetInspection = null;
      }
    }

    const challenge = localEngine.zkpGate.issueChallenge({ minAge });
    const zkpPresentation = localEngine.zkpGate.buildDeterministicFixturePresentation({
      policy: challenge,
      holderAccount: harness.ownerAcct,
      provesMinAge: minAge,
    });
    const canon = buildLocalCis8CanonicalBytesHex({
      concordiumAccount: harness.ownerAcct,
      namespace: chain === "evm" ? "eip155:1" : "solana:mainnet",
      keyType: chain === "evm" ? "secp256k1-uncompressed" : "ed25519",
      publicKeyHex:
        chain === "evm" ? harness.evmId.publicKeyUncompressedHex : harness.solId.publicKeyHex,
    });
    const intentProof =
      chain === "evm"
        ? await signCis8WithEvmKey({
            privateKeyHex: harness.evmId.privateKeyHex,
            concordiumAccount: harness.ownerAcct,
            canonicalBytesHex: canon,
          })
        : signCis8WithSolanaKey({
            identity: harness.solId,
            concordiumAccount: harness.ownerAcct,
            canonicalBytesHex: canon,
          });

    const paymentPayload = await buildSponsoredCcdPaymentPayload({
      senderAddress: harness.payerAcct.accountAddress,
      senderPrivateKeyHex: harness.payerAcct.privateKeyHex,
      senderNonce: harness.payerAcct.nonce,
      payTo: harness.payToAcct,
      feePayer: harness.sponsorAcct.accountAddress,
      amountMicroCcd: localEngine.priceMicroCcd,
      network: localEngine.networkCaip2,
    });

    // Per-request intent: the agent signs this exact call (challenge, payer, payTo, amount,
    // summary hash, nonce, expiry) with the same CIS-8 key, separate from the registration proof.
    const intentSummary = `Cross-chain ${chain.toUpperCase()} agent x402 API request`;
    const requestIntent = await harness.signIntent(
      await localEngine.buildRequestIntentFields({
        resourcePath: "/api/protected/alpha-signal",
        tokenAddress: harness.tokenAddress,
        challengeId: zkpPresentation.challengeId,
        ownerAccount: harness.ownerAcct,
        payerAccount: harness.payerAcct.accountAddress,
        intentSummary,
      }),
    );

    const decision = await localEngine.evaluateProtectedRequest({
      resourcePath: "/api/protected/alpha-signal",
      tokenAddress: harness.tokenAddress,
      intentProof,
      intentSummary,
      requestIntent,
      zkpPresentation,
      paymentPayload,
      minAge,
      customRecord: harness.validRecord,
      customCardRawText: harness.cardRawText,
    });

    res.status(decision.httpStatus).json({
      ok: decision.ok,
      httpStatus: decision.httpStatus,
      reasonCode: decision.reasonCode,
      detail: decision.detail,
      payment: decision.paymentReceipt,
      data: decision.resourceData,
      auditRecordId: decision.auditRecord.recordId,
      requestIntent: decision.auditRecord.actionIntent.requestIntent,
      liveTestnetInspection,
      zkpAttestation: "simulated-fixture",
      settlementMode: decision.paymentReceipt?.mode ?? localEngine.settlementMode,
    });
  });

  app.post("/api/breaker/run", async (req, res) => {
    const attackId = String(req.body?.attackId ?? "") as BreakerAttackId;
    const allowed: BreakerAttackId[] = [
      "rogue-unbound-key",
      "tampered-agent-card",
      "revoked-agent-badge",
      "invalid-zkp-challenge",
      "expired-overamount-x402",
      "replayed-intent-signature",
    ];
    if (!allowed.includes(attackId)) {
      res.status(400).json({ error: `Unsupported attackId '${attackId}'` });
      return;
    }
    const result = await executeBreakerScenario(engine, attackId);
    res.json(result);
  });

  app.get("/api/audit", (_req, res) => {
    res.json({
      records: engine.auditLedger.list(100),
      chainIntegrity: engine.auditLedger.verifyChain(),
    });
  });

  app.get("/api/audit/verify", (_req, res) => {
    const chainIntegrity = engine.auditLedger.verifyChain();
    res.status(chainIntegrity.valid ? 200 : 409).json({
      ok: chainIntegrity.valid,
      totalRecords: engine.auditLedger.size,
      headHash: engine.auditLedger.currentHeadHash,
      chainIntegrity,
      article12FieldMapping: ARTICLE12_FIELD_MAPPING,
    });
  });

  app.get("/api/audit/export", (_req, res) => {
    const bundle = engine.auditLedger.exportBundleJson();
    res.setHeader(
      "content-disposition",
      'attachment; filename="aegis402-eu-ai-act-art12-audit.json"',
    );
    res.json(bundle);
  });

  // x402 Facilitator REST endpoints backed directly by @x402/concordium ExactConcordiumScheme
  app.get("/api/facilitator/supported", (_req, res) => {
    res.json({
      kinds: [
        {
          x402Version: 2,
          scheme: engine.facilitatorScheme.scheme,
          network: engine.networkCaip2,
          extra: engine.facilitatorScheme.getExtra(engine.networkCaip2),
        },
      ],
      extensions: ["concordium-zkp-verify-access"],
      signers: {
        "ccd:*": engine.facilitatorScheme.getSigners(engine.networkCaip2),
      },
    });
  });

  app.post("/api/facilitator/verify", async (req, res) => {
    const { paymentPayload, paymentRequirements } = req.body as {
      paymentPayload: PaymentPayload;
      paymentRequirements: PaymentRequirements;
    };
    const result = await engine.facilitatorScheme.verify(paymentPayload, paymentRequirements);
    res.json(result);
  });

  app.post("/api/facilitator/settle", async (req, res) => {
    const { paymentPayload, paymentRequirements } = req.body as {
      paymentPayload: PaymentPayload;
      paymentRequirements: PaymentRequirements;
    };
    const result = await engine.facilitatorScheme.settle(paymentPayload, paymentRequirements);
    res.json(result);
  });

  // Clean exported helpers reference check (used by CLI)
  void ConcordiumRegistryClient;
  return { app, engine, registry, chainClient };
}
