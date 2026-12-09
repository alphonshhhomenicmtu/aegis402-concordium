import type { BadgeVerificationReport } from "@aegis402/core";
import { CheckCircle2, ExternalLink, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import {
  CCDEXPLORER_CIS8_URL,
  CCDEXPLORER_CIS8004_URL,
  DEFAULT_LIVE_TESTNET_BADGE,
  FAIL_CLOSED_SAMPLE_BADGE,
} from "../demoFallback";

interface Props {
  tokenAddress: string;
  onTokenAddressChange: (val: string) => void;
  onInspect: (overrideToken?: string) => void;
  loading: boolean;
  report: BadgeVerificationReport | null;
  error: string | null;
}

const CHECK_LABELS: Array<{ key: keyof BadgeVerificationReport["checks"]; label: string }> = [
  { key: "onChainAgentFound", label: "On-Chain Agent" },
  { key: "statusActive", label: "Status Active" },
  { key: "hasAgentUri", label: "Agent URI Set" },
  { key: "cardFetched", label: "Card Fetched" },
  { key: "hashMatchesOnChain", label: "SHA-256 Match" },
  { key: "badgeWellFormed", label: "CIS-2 Badge" },
];

export function IdentityPassportPanel({
  tokenAddress,
  onTokenAddressChange,
  onInspect,
  loading,
  report,
  error,
}: Props) {
  return (
    <section className="card">
      <div className="card-header">
        <h2>1. CIS-8004 Badge &amp; Cross-Chain CIS-8 Passport</h2>
        {report && (
          <span className={`pill ${report.badgeValid ? "pill-live" : "pill-deny"}`}>
            {report.badgeValid ? <ShieldCheck size={13} /> : <ShieldAlert size={13} />}
            {report.badgeValid
              ? `Valid (${report.sourceMode})`
              : `Fail-Closed (${report.sourceMode})`}
          </span>
        )}
      </div>

      <p className="card-desc">
        Queries live Concordium Testnet{" "}
        <a
          href={CCDEXPLORER_CIS8004_URL}
          target="_blank"
          rel="noreferrer"
          style={{ color: "var(--accent)", textDecoration: "none" }}
        >
          CIS-8004 <code>&lt;12802,0&gt;</code> <ExternalLink size={11} style={{ verticalAlign: "middle" }} />
        </a>{" "}
        &amp;{" "}
        <a
          href={CCDEXPLORER_CIS8_URL}
          target="_blank"
          rel="noreferrer"
          style={{ color: "var(--teal)", textDecoration: "none" }}
        >
          CIS-8 <code>&lt;12801,0&gt;</code> <ExternalLink size={11} style={{ verticalAlign: "middle" }} />
        </a>{" "}
        directly via hosted MCP, fetches the off-chain A2A Agent Card, and verifies SHA-256
        integrity against on-chain <code>metadata_hash</code>.
      </p>

      <div style={{ display: "flex", gap: 8, marginBottom: 8 }}>
        <input
          className="input-box"
          value={tokenAddress}
          onChange={(e) => onTokenAddressChange(e.target.value)}
          placeholder={`CIS-2 token address (e.g. ${DEFAULT_LIVE_TESTNET_BADGE})`}
        />
        <button className="btn" onClick={() => onInspect()} disabled={loading}>
          {loading ? "Checking..." : "Verify on Testnet"}
        </button>
      </div>

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 14 }}>
        <button
          className="btn btn-secondary"
          style={{ fontSize: 11, padding: "5px 10px" }}
          disabled={loading}
          onClick={() => {
            onTokenAddressChange(DEFAULT_LIVE_TESTNET_BADGE);
            onInspect(DEFAULT_LIVE_TESTNET_BADGE);
          }}
        >
          Live Valid Sample (#2042 · CIS-8 Bound)
        </button>
        <button
          className="btn btn-secondary"
          style={{ fontSize: 11, padding: "5px 10px" }}
          disabled={loading}
          onClick={() => {
            onTokenAddressChange(FAIL_CLOSED_SAMPLE_BADGE);
            onInspect(FAIL_CLOSED_SAMPLE_BADGE);
          }}
        >
          Live Fail-Closed Sample (#1517 · Card 404)
        </button>
      </div>

      {error && (
        <div className="pill pill-deny" style={{ marginBottom: 12 }}>
          {error}
        </div>
      )}

      {report && (
        <>
          <div className="check-grid">
            {CHECK_LABELS.map((item) => {
              const ok = report.checks[item.key];
              return (
                <div key={item.key} className={`check-chip ${ok ? "pass" : "fail"}`}>
                  <span>{item.label}</span>
                  {ok ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                </div>
              );
            })}
          </div>

          {report.issues.length > 0 && (
            <div
              style={{
                marginBottom: 12,
                padding: "8px 10px",
                borderRadius: 8,
                border: "1px solid rgba(239, 68, 68, 0.35)",
                background: "rgba(239, 68, 68, 0.08)",
                fontSize: 12,
                color: "#fecaca",
              }}
            >
              <strong>Fail-Closed Diagnostics:</strong>{" "}
              {report.issues.map((i) => `${i.field}: ${i.message}`).join(" | ")}
            </div>
          )}

          <div className="kv-list">
            <div className="kv-row">
              <span className="kv-label">Badge Token Address</span>
              <span className="mono">{report.tokenAddress}</span>
            </div>
            <div className="kv-row">
              <span className="kv-label">Token ID / Status</span>
              <span className="mono">
                #{report.tokenId ?? "?"} · {report.status} ({report.network})
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-label">Concordium Owner Account</span>
              <span className="mono">{report.ownerAccount ?? "-"}</span>
            </div>
            <div className="kv-row">
              <span className="kv-label">Payment Wallet (agentWallet)</span>
              <span className="mono">{report.agentWallet ?? "Unset (optional)"}</span>
            </div>
            <div className="kv-row">
              <span className="kv-label">CIS-8 External Key Binding</span>
              <span className="mono">
                {report.externalReference
                  ? `${report.externalReference.key.namespace} · ${report.externalReference.key.key_type} · ${report.externalReference.key.public_key_hex.slice(0, 24)}...`
                  : "None attached"}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-label">Agent Card URI</span>
              <span className="mono">{report.agentUri ?? "None"}</span>
            </div>
            <div className="kv-row">
              <span className="kv-label">On-Chain vs Fetched SHA-256</span>
              <span className="mono">
                {report.checks.hashMatchesOnChain ? "MATCH" : "MISMATCH"} (
                {report.fetchedCardSha256Hex?.slice(0, 18) ?? "none"}...)
              </span>
            </div>
          </div>
          <p style={{ margin: "10px 0 0", fontSize: 11, color: "var(--muted)" }}>
            Note: Public Concordium Testnet registry samples are queried read-only (not owned by
            Aegis402). Paste any Testnet CIS-2 badge address above to inspect it live.
          </p>
        </>
      )}
    </section>
  );
}
