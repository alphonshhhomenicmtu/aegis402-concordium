import { CheckCircle2, Lock, Send } from "lucide-react";

interface GatewayCallResponse {
  ok: boolean;
  httpStatus: number;
  reasonCode: string;
  detail?: string;
  data?: unknown;
  payment?: {
    mode?: string;
    transactionHash?: string;
    explorerUrl?: string;
    feeSponsorAccount?: string;
    payToAccount?: string;
    amountAtomic?: string;
    asset?: string;
  };
  auditRecordId?: string;
  requestIntent?: {
    status: string;
    reasonCode: string;
    intentSummarySigned: boolean;
    scheme?: string;
    nonce?: string;
    expiresAtUtc?: string;
    payloadSha256Hex?: string;
  };
}

interface Props {
  tokenAddress: string;
  chain: "evm" | "solana";
  onChainChange: (chain: "evm" | "solana") => void;
  minAge: number;
  onMinAgeChange: (age: number) => void;
  onTriggerSponsoredFlow: () => void;
  loading: boolean;
  lastResponse: GatewayCallResponse | null;
}

const FACILITATOR_RULES = [
  "1. V1 Tx Format",
  "2. Sender Identity",
  "3. Sponsor Match",
  "4. Recipient == payTo",
  "5. Exact Amount",
  "6. Asset / PLT Type",
  "7. Expiry Window (<=120s)",
  "8. Sender Signature",
  "9. Payload Safety",
];

export function X402GatewayFlow({
  tokenAddress,
  chain,
  onChainChange,
  minAge,
  onMinAgeChange,
  onTriggerSponsoredFlow,
  loading,
  lastResponse,
}: Props) {
  const passedAllRules = Boolean(lastResponse?.ok && lastResponse?.payment);

  return (
    <section className="card">
      <div className="card-header">
        <h2>2. ZKP + Sponsored @x402/concordium Flow</h2>
        {lastResponse && (
          <span className={`pill ${lastResponse.ok ? "pill-live" : "pill-deny"}`}>
            {lastResponse.ok ? <CheckCircle2 size={13} /> : <Lock size={13} />}
            HTTP {lastResponse.httpStatus} · {lastResponse.reasonCode}
          </span>
        )}
      </div>

      <p className="card-desc">
        Executes a full HTTP 402 flow: requests <code>/api/protected/alpha-signal</code>, validates
        CIS-8004 + CIS-8 key, answers <code>IdStatementBuilder(minAge={minAge})</code> ZKP
        challenge, verifies a per-request <code>AEGIS402_INTENT v1</code> signature (nonce, expiry,
        payer, payTo, amount and summary hash) before any budget is reserved, and settles atomic{" "}
        <code>CCD</code> via V1 Sponsored x402 Transaction.
      </p>

      <div style={{ display: "grid", gap: 10, marginBottom: 14 }}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            className={`btn ${chain === "evm" ? "" : "btn-secondary"}`}
            onClick={() => onChainChange("evm")}
          >
            EVM Key (secp256k1 / EIP-155)
          </button>
          <button
            className={`btn ${chain === "solana" ? "" : "btn-secondary"}`}
            onClick={() => onChainChange("solana")}
          >
            Solana Key (ed25519 / solana:mainnet)
          </button>
          <select
            className="input-box"
            style={{ width: "auto" }}
            value={minAge}
            onChange={(e) => onMinAgeChange(Number(e.target.value))}
          >
            <option value={18}>ZKP Policy: Age &gt;= 18</option>
            <option value={21}>ZKP Policy: Age &gt;= 21</option>
          </select>
        </div>

        <button className="btn" onClick={onTriggerSponsoredFlow} disabled={loading}>
          <Send size={14} />
          {loading
            ? "Executing 402 -> Verify -> Settle..."
            : `Run Verified x402 Call for ${tokenAddress.slice(0, 12)}...`}
        </button>
      </div>

      <div className="rule-box">
        <div className="rule-box-title">
          @x402/concordium ExactConcordiumScheme 9-Rule Facilitator Trace
        </div>
        <div className="rule-grid">
          {FACILITATOR_RULES.map((rule) => (
            <div key={rule} className={`rule-item ${passedAllRules ? "pass" : ""}`}>
              <CheckCircle2 size={12} style={{ color: passedAllRules ? "#22c55e" : "#64748b", flexShrink: 0 }} />
              <span>{rule}</span>
            </div>
          ))}
        </div>
      </div>

      {lastResponse && (
        <div>
          {lastResponse.requestIntent && (
            <div className="kv-list" style={{ marginBottom: 12 }}>
              <div className="kv-row">
                <span className="kv-label">Per-Request Intent</span>
                <span
                  className={`pill ${
                    lastResponse.requestIntent.status === "VERIFIED" ? "pill-live" : "pill-deny"
                  }`}
                >
                  {lastResponse.requestIntent.status} · {lastResponse.requestIntent.reasonCode}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Intent Scheme</span>
                <span className="mono">{lastResponse.requestIntent.scheme ?? "N/A"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Single-Use Nonce</span>
                <span className="mono">{lastResponse.requestIntent.nonce ?? "N/A"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Intent Expires</span>
                <span className="mono">{lastResponse.requestIntent.expiresAtUtc ?? "N/A"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Signed Payload SHA-256</span>
                <span className="mono">
                  {lastResponse.requestIntent.payloadSha256Hex?.slice(0, 24) ?? "N/A"}...
                </span>
              </div>
            </div>
          )}
          {lastResponse.payment && (
            <div className="kv-list" style={{ marginBottom: 12 }}>
              <div className="kv-row">
                <span className="kv-label">Settlement Mode</span>
                <span
                  className={`pill ${
                    lastResponse.payment.mode === "live-testnet-bft" ? "pill-live" : "pill-sim"
                  }`}
                >
                  {lastResponse.payment.mode ?? "facilitator-verified-simulated"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Fee Sponsor</span>
                <span className="mono">{lastResponse.payment.feeSponsorAccount ?? "N/A"}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Amount Settled</span>
                <span className="mono">
                  {lastResponse.payment.amountAtomic ?? "10000"} microCCD (0.01 CCD)
                </span>
              </div>
              {lastResponse.payment.explorerUrl && (
                <div className="kv-row">
                  <span className="kv-label">CCDExplorer Proof</span>
                  <a
                    href={lastResponse.payment.explorerUrl}
                    target="_blank"
                    rel="noreferrer"
                    style={{ color: "var(--accent)", fontSize: 12 }}
                  >
                    {lastResponse.payment.transactionHash?.slice(0, 18)}...
                  </a>
                </div>
              )}
            </div>
          )}
          <div className="code-block">{JSON.stringify(lastResponse, null, 2)}</div>
        </div>
      )}
    </section>
  );
}
