import type { Article12AuditRecord } from "@aegis402/core";
import { Download, RefreshCw } from "lucide-react";

interface Props {
  records: Article12AuditRecord[];
  onRefresh: () => void;
  onDownloadBundle: () => void;
}

export function Article12LedgerPanel({ records, onRefresh, onDownloadBundle }: Props) {
  const allowCount = records.filter((r) => r.decision === "ALLOW").length;
  const denyCount = records.filter((r) => r.decision === "DENY").length;

  return (
    <section className="card">
      <div className="card-header">
        <h2>4. EU AI Act Article 12 Compliance Ledger</h2>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="btn btn-secondary" onClick={onRefresh}>
            <RefreshCw size={13} />
            Refresh
          </button>
          <button className="btn" onClick={onDownloadBundle}>
            <Download size={13} />
            Export Art. 12 JSON
          </button>
        </div>
      </div>

      <p className="card-desc">
        Every request appends to a tamper-evident SHA-256 hash chain (<code>seq</code>,{" "}
        <code>prevHash</code>, <code>recordSha256Hex</code>) linking external EVM/Solana key,
        CIS-8004 accountable owner, zero-PII ZKP decision, and x402 settlement outcome (Regulation
        (EU) 2024/1689 Art. 12).
      </p>

      <div className="metrics-bar">
        <div className="metric-card">
          <div className="metric-num">{records.length}</div>
          <div className="metric-label">Chained Records</div>
        </div>
        <div className="metric-card">
          <div className="metric-num" style={{ color: "var(--ok)" }}>
            {allowCount}
          </div>
          <div className="metric-label">ALLOW Settlements</div>
        </div>
        <div className="metric-card">
          <div className="metric-num" style={{ color: "var(--danger)" }}>
            {denyCount}
          </div>
          <div className="metric-label">DENY Blocks</div>
        </div>
        <div className="metric-card">
          <div className="metric-num" style={{ fontSize: 14, paddingTop: 4, color: "var(--ok)" }}>
            SHA-256 Hash Chain
          </div>
          <div className="metric-label">Reg. (EU) 2024/1689 Art. 12</div>
        </div>
      </div>

      {records.length === 0 ? (
        <div style={{ color: "var(--muted)", fontSize: 13, padding: "12px 0" }}>
          No gateway evaluations logged yet. Trigger a Verified x402 Call or Breaker Lab exploit to
          populate tamper-evident audit records.
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="audit-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>Time (UTC)</th>
                <th>Decision</th>
                <th>Reason Code</th>
                <th>Chain Agent</th>
                <th>Badge / Owner</th>
                <th>ZKP Gate</th>
                <th>Request Intent</th>
                <th>Prev Hash</th>
                <th>Record SHA-256</th>
              </tr>
            </thead>
            <tbody>
              {records.map((rec) => (
                <tr key={rec.recordId}>
                  <td className="mono-left">#{rec.seq}</td>
                  <td className="mono-left">{rec.timestampUtc.replace("T", " ").slice(0, 19)}</td>
                  <td>
                    <span className={`pill ${rec.decision === "ALLOW" ? "pill-live" : "pill-deny"}`}>
                      {rec.decision}
                    </span>
                  </td>
                  <td className="mono-left">{rec.reasonCode}</td>
                  <td className="mono-left">
                    {rec.actionIntent.chain}: {rec.actionIntent.agentAddress.slice(0, 14)}...
                  </td>
                  <td className="mono-left">
                    {rec.identityAnchor.tokenAddress.slice(0, 14)}... (
                    {rec.identityAnchor.badgeValid ? "Active" : "Blocked"})
                  </td>
                  <td className="mono-left">{rec.zkpCompliance.reasonCode}</td>
                  <td className="mono-left">
                    {rec.actionIntent.requestIntent?.status ?? "LEGACY"}
                    {rec.actionIntent.requestIntent?.intentSummarySigned ? " (summary signed)" : ""}
                  </td>
                  <td className="mono-left">{rec.prevHash.slice(0, 12)}...</td>
                  <td className="mono-left">{rec.recordSha256Hex.slice(0, 16)}...</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
