import type { BadgeVerificationReport } from "@aegis402/core";
import { CheckCircle2, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";

interface Props {
  tokenAddress: string;
  onTokenAddressChange: (val: string) => void;
  onInspect: () => void;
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
            {report.badgeValid ? `Valid (${report.sourceMode})` : "Verification Failed"}
          </span>
        )}
      </div>

      <p className="card-desc">
        Verifies live Concordium Testnet CIS-8004 <code>&lt;12802,0&gt;</code> &amp; CIS-8{" "}
        <code>&lt;12801,0&gt;</code> bindings, fetches the ERC-8004 / A2A Agent Card, and validates
        SHA-256 integrity against on-chain <code>metadata_hash</code>.
      </p>

      <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
        <input
          className="input-box"
          value={tokenAddress}
          onChange={(e) => onTokenAddressChange(e.target.value)}
          placeholder="CIS-2 token address (e.g. JyP9YMpZiLonUUpnUG9Xc)"
        />
        <button className="btn" onClick={onInspect} disabled={loading}>
          {loading ? "Checking..." : "Verify on Testnet"}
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
        </>
      )}
    </section>
  );
}
