import { useEffect, useState } from "react";
import type { Article12AuditRecord, BadgeVerificationReport, BreakerScenarioResult } from "@aegis402/core";
import { Activity, FileCheck2, Flame, Shield } from "lucide-react";
import { IdentityPassportPanel } from "./components/IdentityPassportPanel";
import { X402GatewayFlow } from "./components/X402GatewayFlow";
import { BreakerLabPanel } from "./components/BreakerLabPanel";
import { Article12LedgerPanel } from "./components/Article12LedgerPanel";
import {
  exportStaticAuditBundle,
  getStaticAuditRecords,
  getStaticChainSnapshot,
  isStaticDemoMode,
  runBreakerAttackStatic,
  runSponsoredFlowStatic,
  verifyBadgeStatic,
  type ChainSnapshot,
} from "./demoFallback";

const DEFAULT_TESTNET_BADGE = "JyP9YMpZiLonUUpnUG9Xc";

type TabKey = "gateway" | "breaker" | "ledger";

export function App() {
  const [tab, setTab] = useState<TabKey>("gateway");
  const [tokenAddress, setTokenAddress] = useState(DEFAULT_TESTNET_BADGE);
  const [passportLoading, setPassportLoading] = useState(false);
  const [passportReport, setPassportReport] = useState<BadgeVerificationReport | null>(null);
  const [passportError, setPassportError] = useState<string | null>(null);
  const [chainSnapshot, setChainSnapshot] = useState<ChainSnapshot | null>(null);

  const [chain, setChain] = useState<"evm" | "solana">("evm");
  const [minAge, setMinAge] = useState<number>(18);
  const [flowLoading, setFlowLoading] = useState(false);
  const [flowResponse, setFlowResponse] = useState<any>(null);

  const [breakerResults, setBreakerResults] = useState<Record<string, BreakerScenarioResult>>({});
  const [runningAttack, setRunningAttack] = useState<string | null>(null);
  const [auditRecords, setAuditRecords] = useState<Article12AuditRecord[]>([]);
  const [staticMode, setStaticMode] = useState<boolean>(() => isStaticDemoMode());

  async function refreshChainSnapshot() {
    if (staticMode) {
      setChainSnapshot(getStaticChainSnapshot());
      return;
    }
    try {
      const res = await fetch("/api/chain-snapshot");
      if (res.ok) {
        setChainSnapshot((await res.json()) as ChainSnapshot);
        return;
      }
    } catch {
      // Gateway may not be running in static preview mode
    }
    setStaticMode(true);
    setChainSnapshot(getStaticChainSnapshot());
  }

  async function refreshAuditLedger() {
    if (staticMode) {
      setAuditRecords(getStaticAuditRecords());
      return;
    }
    try {
      const res = await fetch("/api/audit");
      if (res.ok) {
        const data = (await res.json()) as { records: Article12AuditRecord[] };
        setAuditRecords(data.records ?? []);
        return;
      }
    } catch {
      // Gateway may not be running in static preview mode
    }
    setStaticMode(true);
    setAuditRecords(getStaticAuditRecords());
  }

  async function handleInspectBadge() {
    setPassportLoading(true);
    setPassportError(null);
    if (staticMode) {
      setPassportReport(verifyBadgeStatic(tokenAddress));
      setPassportLoading(false);
      return;
    }
    try {
      const res = await fetch(
        `/api/verify-badge?tokenAddress=${encodeURIComponent(tokenAddress.trim())}&network=testnet`,
      );
      if (!res.ok) {
        setStaticMode(true);
        setPassportReport(verifyBadgeStatic(tokenAddress));
      } else {
        const data = await res.json();
        setPassportReport(data as BadgeVerificationReport);
      }
    } catch {
      setStaticMode(true);
      setPassportReport(verifyBadgeStatic(tokenAddress));
    } finally {
      setPassportLoading(false);
    }
  }

  async function handleRunX402Demo() {
    setFlowLoading(true);
    try {
      if (staticMode) {
        const data = await runSponsoredFlowStatic({
          tokenAddress: tokenAddress.trim(),
          chain,
          minAge,
        });
        setFlowResponse(data);
        setAuditRecords(getStaticAuditRecords());
        return;
      }
      const res = await fetch("/api/demo/sponsored-call", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tokenAddress: tokenAddress.trim(),
          chain,
          minAge,
        }),
      });
      if (!res.ok) {
        setStaticMode(true);
        const data = await runSponsoredFlowStatic({
          tokenAddress: tokenAddress.trim(),
          chain,
          minAge,
        });
        setFlowResponse(data);
        setAuditRecords(getStaticAuditRecords());
        return;
      }
      const data = await res.json();
      setFlowResponse(data);
      await refreshAuditLedger();
    } catch {
      setStaticMode(true);
      const data = await runSponsoredFlowStatic({
        tokenAddress: tokenAddress.trim(),
        chain,
        minAge,
      });
      setFlowResponse(data);
      setAuditRecords(getStaticAuditRecords());
    } finally {
      setFlowLoading(false);
    }
  }

  async function handleRunAttack(attackId: BreakerScenarioResult["attackId"]) {
    setRunningAttack(attackId);
    try {
      if (staticMode) {
        const data = await runBreakerAttackStatic(attackId);
        setBreakerResults((prev) => ({ ...prev, [attackId]: data }));
        setAuditRecords(getStaticAuditRecords());
        return;
      }
      const res = await fetch("/api/breaker/run", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ attackId }),
      });
      if (!res.ok) {
        setStaticMode(true);
        const data = await runBreakerAttackStatic(attackId);
        setBreakerResults((prev) => ({ ...prev, [attackId]: data }));
        setAuditRecords(getStaticAuditRecords());
        return;
      }
      const data = (await res.json()) as BreakerScenarioResult;
      setBreakerResults((prev) => ({ ...prev, [attackId]: data }));
      await refreshAuditLedger();
    } catch {
      setStaticMode(true);
      const data = await runBreakerAttackStatic(attackId);
      setBreakerResults((prev) => ({ ...prev, [attackId]: data }));
      setAuditRecords(getStaticAuditRecords());
    } finally {
      setRunningAttack(null);
    }
  }

  async function handleRunAllAttacks() {
    const ids: Array<BreakerScenarioResult["attackId"]> = [
      "rogue-unbound-key",
      "tampered-agent-card",
      "revoked-agent-badge",
      "invalid-zkp-challenge",
      "expired-overamount-x402",
      "replayed-intent-signature",
    ];
    for (const id of ids) {
      await handleRunAttack(id);
    }
  }

  function handleDownloadBundle() {
    if (staticMode) {
      exportStaticAuditBundle();
      return;
    }
    window.open("/api/audit/export", "_blank", "noopener,noreferrer");
  }

  useEffect(() => {
    void refreshChainSnapshot();
    void handleInspectBadge();
    void refreshAuditLedger();
  }, []);

  const blockedCount = Object.values(breakerResults).filter((r) => r.blocked).length;

  return (
    <div className="app-shell">
      <header className="header-bar">
        <div>
          <h1 className="header-title">
            <Shield size={22} style={{ color: "#38bdf8", flexShrink: 0 }} />
            Aegis402 — Cross-Chain Trusted Agent Firewall
          </h1>
          <p className="header-sub">
            CIS-8004 Accountable Identity + EVM/Solana CIS-8 Binding + Zero-PII Verify &amp; Access +
            @x402/concordium Sponsored Settlement + EU AI Act Art. 12
          </p>
        </div>
        <div className="pill-row">
          <span className="pill pill-live">CIS-8004 &lt;12802,0&gt;</span>
          <span className="pill pill-teal">CIS-8 &lt;12801,0&gt;</span>
          <span className={`pill ${staticMode ? "pill-sim" : "pill-live"}`}>
            {staticMode
              ? "Static Preview (facilitator-verified-simulated)"
              : "Connected to Local Gateway"}
          </span>
        </div>
      </header>

      <section className="telemetry-strip" aria-label="Concordium Testnet Telemetry">
        <div className="telemetry-cell">
          <span className="telemetry-label">Concordium Network</span>
          <span className="telemetry-value">
            {chainSnapshot ? `${chainSnapshot.network.toUpperCase()} (${chainSnapshot.grpcEndpoint})` : "Testnet gRPC v2"}
          </span>
        </div>
        <div className="telemetry-cell">
          <span className="telemetry-label">Finalized / Best Block</span>
          <span className="telemetry-value">
            {chainSnapshot
              ? `#${chainSnapshot.lastFinalizedBlockHeight} / #${chainSnapshot.bestBlockHeight}`
              : "Connecting..."}
          </span>
        </div>
        <div className="telemetry-cell">
          <span className="telemetry-label">On-Chain Contracts</span>
          <span className="telemetry-value">
            {chainSnapshot
              ? `CIS-8004 <${chainSnapshot.cis8004Contract.index},${chainSnapshot.cis8004Contract.subindex}> · CIS-8 <${chainSnapshot.cis8Contract.index},${chainSnapshot.cis8Contract.subindex}>`
              : "CIS-8004 <12802,0> · CIS-8 <12801,0>"}
          </span>
        </div>
        <div className="telemetry-cell">
          <span className="telemetry-label">Compliance &amp; Security</span>
          <span className="telemetry-value">
            {blockedCount}/6 Guards Verified · {auditRecords.length} Art. 12 Seals
          </span>
        </div>
      </section>

      <section className="pipeline-stepper" aria-label="5-Stage Firewall Pipeline">
        <div className={`pipeline-step ${flowResponse?.ok ? "active" : ""}`}>
          <span className="pipeline-step-num">Stage 01</span>
          <span className="pipeline-step-title">Cross-Chain Intent</span>
          <span className="pipeline-step-sub">EVM secp256k1 / Solana Ed25519</span>
        </div>
        <div className={`pipeline-step ${passportReport?.badgeValid ? "active" : ""}`}>
          <span className="pipeline-step-num">Stage 02</span>
          <span className="pipeline-step-title">CIS-8004 &amp; CIS-8</span>
          <span className="pipeline-step-sub">Badge + Card SHA-256 Match</span>
        </div>
        <div className={`pipeline-step ${flowResponse?.ok ? "active" : ""}`}>
          <span className="pipeline-step-num">Stage 03</span>
          <span className="pipeline-step-title">Verify &amp; Access ZKP</span>
          <span className="pipeline-step-sub">IdStatementBuilder (Zero PII)</span>
        </div>
        <div className={`pipeline-step ${flowResponse?.payment?.settled ? "active" : ""}`}>
          <span className="pipeline-step-num">Stage 04</span>
          <span className="pipeline-step-title">@x402/concordium</span>
          <span className="pipeline-step-sub">9-Rule V1 Sponsored CCD</span>
        </div>
        <div className={`pipeline-step ${auditRecords.length > 0 ? "active" : ""}`}>
          <span className="pipeline-step-num">Stage 05</span>
          <span className="pipeline-step-title">EU AI Act Art. 12</span>
          <span className="pipeline-step-sub">SHA-256 Tamper-Evident Seal</span>
        </div>
      </section>

      <nav className="tab-nav">
        <button className={`tab-btn ${tab === "gateway" ? "active" : ""}`} onClick={() => setTab("gateway")}>
          <Activity size={14} />
          Identity &amp; x402 Gateway
        </button>
        <button className={`tab-btn ${tab === "breaker" ? "active" : ""}`} onClick={() => setTab("breaker")}>
          <Flame size={14} />
          Adversarial Breaker Lab ({Object.keys(breakerResults).length}/6)
        </button>
        <button className={`tab-btn ${tab === "ledger" ? "active" : ""}`} onClick={() => setTab("ledger")}>
          <FileCheck2 size={14} />
          EU AI Act Art. 12 Ledger ({auditRecords.length})
        </button>
      </nav>

      {tab === "gateway" && (
        <div className="grid-2">
          <IdentityPassportPanel
            tokenAddress={tokenAddress}
            onTokenAddressChange={setTokenAddress}
            onInspect={handleInspectBadge}
            loading={passportLoading}
            report={passportReport}
            error={passportError}
          />
          <X402GatewayFlow
            tokenAddress={tokenAddress}
            chain={chain}
            onChainChange={setChain}
            minAge={minAge}
            onMinAgeChange={setMinAge}
            onTriggerSponsoredFlow={handleRunX402Demo}
            loading={flowLoading}
            lastResponse={flowResponse}
          />
        </div>
      )}

      {tab === "breaker" && (
        <BreakerLabPanel
          results={breakerResults}
          runningId={runningAttack}
          onRunAttack={handleRunAttack}
          onRunAll={handleRunAllAttacks}
        />
      )}

      {tab === "ledger" && (
        <Article12LedgerPanel
          records={auditRecords}
          onRefresh={refreshAuditLedger}
          onDownloadBundle={handleDownloadBundle}
        />
      )}
    </div>
  );
}
