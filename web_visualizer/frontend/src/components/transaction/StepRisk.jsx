import Tooltip from "./Tooltip";
import { InfoCallout, SectionHeader, TechDetails } from "./TxPrimitives";
import { warningDesc } from "./txHelpers";

export default function StepRisk({ d }) {
  const rbf      = d.rbf_signaling;
  const locktime = d.locktime;
  const ltType   = d.locktime_type;
  const warnings = d.warnings ?? [];

  return (
    <section className="tx-section story-step">
      <SectionHeader step="05" icon="⚠️" title="Is Anything Risky?"
        subtitle="RBF signaling, timelocks, and warnings" />

      <div className="risk-grid">
        {/* RBF card */}
        <div className={`risk-card ${rbf ? "risk-card--warn" : "risk-card--ok"}`}>
          <div className="risk-card-header">
            <span className="risk-icon">🔁</span>
            <div>
              <p className="risk-name">Replace-By-Fee (<Tooltip term="rbf">RBF</Tooltip>)</p>
              <span className={`risk-status ${rbf ? "risk-status--warn" : "risk-status--ok"}`}>
                {rbf ? "⚠️ Signaling RBF" : "✓ Not signaling"}
              </span>
            </div>
          </div>
          <p className="risk-desc">
            If a transaction signals <Tooltip term="rbf">RBF</Tooltip>, the sender can broadcast
            a new version with a higher fee before it confirms — effectively cancelling the
            original. Recipients should wait for at least one confirmation.
          </p>
          <div className="rbf-flow">
            <div className="rbf-node rbf-node--orig">
              <p className="rbf-node-label">Original TX</p>
              <p className="rbf-node-sub">Low fee</p>
            </div>
            <div className="rbf-arrow">→</div>
            <div className="rbf-node rbf-node--stuck">
              <p className="rbf-node-label">In Mempool</p>
              <p className="rbf-node-sub">Unconfirmed</p>
            </div>
            <div className="rbf-arrow">→</div>
            <div className={`rbf-node ${rbf ? "rbf-node--replace" : "rbf-node--disabled"}`}>
              <p className="rbf-node-label">{rbf ? "Can Replace" : "Cannot Replace"}</p>
              <p className="rbf-node-sub">{rbf ? "Higher fee version" : "RBF not flagged"}</p>
            </div>
          </div>
          <TechDetails label="Show nSequence values (RBF is signaled when any input nSequence < 0xFFFFFFFE)">
            {d.vin.map((inp, i) => (
              <div key={i} className="tech-row">
                <span>Input #{i} nSequence</span>
                <span className="mono">{inp.sequence}{inp.sequence < 0xFFFFFFFE ? " ← below threshold (RBF)" : ""}</span>
              </div>
            ))}
          </TechDetails>
        </div>

        {/* Timelock card */}
        <div className={`risk-card ${locktime > 0 && ltType !== "none" ? "risk-card--info" : "risk-card--ok"}`}>
          <div className="risk-card-header">
            <span className="risk-icon">⏳</span>
            <div>
              <p className="risk-name"><Tooltip term="timelock">Timelock</Tooltip> (nLocktime)</p>
              <span className={`risk-status ${locktime > 0 && ltType !== "none" ? "risk-status--info" : "risk-status--ok"}`}>
                {locktime === 0 || ltType === "none" ? "✓ No timelock" : `⏳ Active — ${ltType}`}
              </span>
            </div>
          </div>
          <p className="risk-desc">
            An absolute <Tooltip term="timelock">timelock</Tooltip> (nLocktime) stops this
            transaction from being mined until a certain block or time is reached. There's
            also a relative timelock per-input (nSequence) that counts from when the previous
            output was confirmed.
          </p>
          <div className="timelock-explainer">
            <div className="timelock-row">
              <span className="tl-type">Block Height</span>
              <span className="tl-val">value &lt; 500,000,000 — wait until block #N</span>
            </div>
            <div className="timelock-row">
              <span className="tl-type">Unix Timestamp</span>
              <span className="tl-val">value ≥ 500,000,000 — wait until date/time</span>
            </div>
          </div>
          {locktime > 0 && ltType !== "none" && (
            <div className="tech-row" style={{ marginTop: "0.5rem" }}>
              <span>Raw nLocktime</span>
              <span className="mono">{locktime} ({ltType})</span>
            </div>
          )}
          <TechDetails label="Show per-input relative timelock (nSequence) values">
            {d.vin.map((inp, i) => (
              <div key={i} className="tech-row">
                <span>Input #{i}</span>
                <span className="mono">
                  nSequence = {inp.sequence}{" "}
                  {inp.relative_timelock?.enabled ? "— relative timelock active" : "— not active"}
                </span>
              </div>
            ))}
          </TechDetails>
        </div>
      </div>

      {warnings.length > 0 && (
        <div className="warnings-box">
          <p className="warnings-title">⚠️ Warnings</p>
          {warnings.map((w, i) => (
            <div key={i} className="warning-item">
              <span className="warning-code">{w.code}</span>
              <span className="warning-desc">{warningDesc(w.code)}</span>
            </div>
          ))}
        </div>
      )}

      {warnings.length === 0 && !rbf && (locktime === 0 || ltType === "none") && (
        <InfoCallout icon="✅" variant="ok">
          No warnings. No RBF signaling and no active timelock.
        </InfoCallout>
      )}
    </section>
  );
}
