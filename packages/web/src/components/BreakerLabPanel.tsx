import type { BreakerScenarioResult } from "@aegis402/core";
import { AlertTriangle, CheckCircle2, Flame } from "lucide-react";

const ATTACK_CATALOG: Array<{
  id: BreakerScenarioResult["attackId"];
  title: string;
  guard: string;
  description: string;
}> = [
  {
    id: "rogue-unbound-key",
    title: "1. Rogue Unbound EVM/Solana Key",
    guard: "CIS-8 <12801,0> Key Binding Gate",
    description:
      "Calls the gateway with a valid EVM signature whose pubkey is missing from CIS-8 <12801,0>.",
  },
  {
    id: "tampered-agent-card",
    title: "2. Tampered Agent Card JSON",
    guard: "On-Chain SHA-256 Integrity Gate",
    description:
      "Modifies hosted Agent Card capability metadata after mint so SHA-256 diverges from on-chain metadata_hash.",
  },
  {
    id: "revoked-agent-badge",
    title: "3. Revoked CIS-8004 Agent Badge",
    guard: "CIS-8004 <12802,0> Status Gate",
    description:
      "Presents a once-valid agent NFT whose owner invoked revoke() (status=Revoked, cleared CIS-8 & wallet).",
  },
  {
    id: "invalid-zkp-challenge",
    title: "4. Underage / Replayed ZKP Challenge",
    guard: "Verify & Access IdStatementBuilder",
    description:
      "Submits an expired or age-failing Verify & Access proof against IdStatementBuilder(minAge=18).",
  },
  {
    id: "expired-overamount-x402",
    title: "5. Expired / Tampered x402 Sponsored Payload",
    guard: "ExactConcordiumScheme 9-Rule Facilitator",
    description:
      "Sends an expired or under-paying V1 sponsored transaction to trigger ExactConcordiumScheme 9-rule rejection.",
  },
  {
    id: "replayed-intent-signature",
    title: "6. Replayed / Hijacked Request Intent",
    guard: "AEGIS402_INTENT v1 Per-Request Signature",
    description:
      "Reuses an honest agent's signed intent with the attacker's own x402 payment to drain the agent's spending caps.",
  },
];

interface Props {
  results: Record<string, BreakerScenarioResult>;
  runningId: string | null;
  onRunAttack: (attackId: BreakerScenarioResult["attackId"]) => void;
  onRunAll: () => void;
}

export function BreakerLabPanel({ results, runningId, onRunAttack, onRunAll }: Props) {
  const executed = Object.values(results);
  const blockedCount = executed.filter((r) => r.blocked).length;
  const bypassCount = executed.filter((r) => !r.blocked).length;

  return (
    <section className="card">
      <div className="card-header">
        <h2>3. Adversarial Breaker Lab (6 Fail-Closed Guard Proofs)</h2>
        <button className="btn btn-danger" onClick={onRunAll} disabled={runningId !== null}>
          <Flame size={14} />
          {runningId ? `Running ${runningId}...` : "Run All 6 Attacks"}
        </button>
      </div>
      <p className="card-desc">
        Every attack executes against the live Express policy firewall and logs a permanent DENY
        record in the EU AI Act Art. 12 compliance ledger.
      </p>

      <div className="metrics-bar">
        <div className="metric-card">
          <div className="metric-num">{executed.length} / 6</div>
          <div className="metric-label">Attacks Executed</div>
        </div>
        <div className="metric-card">
          <div className="metric-num" style={{ color: "var(--ok)" }}>
            {blockedCount} / 6
          </div>
          <div className="metric-label">Fail-Closed Blocked</div>
        </div>
        <div className="metric-card">
          <div className="metric-num" style={{ color: bypassCount === 0 ? "var(--ok)" : "var(--danger)" }}>
            {bypassCount}
          </div>
          <div className="metric-label">Policy Bypasses</div>
        </div>
      </div>

      <div className="attack-grid">
        {ATTACK_CATALOG.map((atk) => {
          const res = results[atk.id];
          return (
            <div key={atk.id} className="attack-card">
              <div className="attack-top">
                <div>
                  <strong>{atk.title}</strong>
                  <div style={{ fontSize: 11, color: "var(--teal)", marginTop: 2 }}>{atk.guard}</div>
                </div>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  {res && (
                    <span className={`pill ${res.blocked ? "pill-live" : "pill-deny"}`}>
                      {res.blocked ? <CheckCircle2 size={12} /> : <AlertTriangle size={12} />}
                      {res.blocked
                        ? `BLOCKED HTTP ${res.actualHttpStatus} · ${res.actualReasonCode}`
                        : `BYPASSED (${res.actualReasonCode})`}
                    </span>
                  )}
                  <button
                    className="btn btn-secondary"
                    disabled={runningId !== null}
                    onClick={() => onRunAttack(atk.id)}
                  >
                    Fire Exploit
                  </button>
                </div>
              </div>
              <div style={{ color: "var(--muted)", fontSize: 12 }}>{atk.description}</div>
              {res && (
                <div className="mono-left" style={{ color: "#93c5fd" }}>
                  {res.detail} · Audit ID: {res.auditRecordId}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
