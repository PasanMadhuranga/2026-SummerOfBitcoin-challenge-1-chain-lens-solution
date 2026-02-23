import { SectionHeader } from "../transaction/TxPrimitives";
import { ScriptBadge } from "../transaction/TxPrimitives";
import { InfoCallout } from "./BlockPrimitives";
import { num, scriptColor } from "./blockHelpers";

// Canonical display order — most common first
const ORDER = ["p2wpkh", "p2tr", "p2sh", "p2pkh", "p2wsh", "op_return", "unknown"];

export default function StepScriptTypes({ d }) {
  const summary = d.block_stats.script_type_summary ?? {};
  const total   = Object.values(summary).reduce((a, b) => a + b, 0);

  // Build rows in ORDER, then append any unexpected types at the end
  const rows = [
    ...ORDER.filter(k => summary[k] > 0),
    ...Object.keys(summary).filter(k => !ORDER.includes(k) && summary[k] > 0),
  ].map(type => ({
    type,
    count: summary[type],
    pct: total > 0 ? ((summary[type] / total) * 100).toFixed(1) : "0.0",
  }));

  const segwitPct = total > 0
    ? ((((summary.p2wpkh ?? 0) + (summary.p2tr ?? 0)) / total) * 100).toFixed(1)
    : "0.0";

  return (
    <section className="blk-section story-step">
      <SectionHeader
        step="04" icon="🔐"
        title="Script Type Breakdown"
        subtitle="What kinds of addresses received outputs in this block"
      />

      {/* Horizontal bar chart */}
      <div className="script-chart">
        {rows.map(({ type, count, pct }) => {
          const color = scriptColor(type);
          return (
            <div key={type} className="script-chart-row">
              <div className="script-chart-label">
                <ScriptBadge type={type} />
              </div>
              <div className="script-chart-bar-wrap">
                <div className="script-chart-bar-track">
                  <div
                    className="script-chart-bar-fill"
                    style={{ width: `${pct}%`, background: color + "88" }}
                  />
                </div>
                <span className="script-chart-count">{num(count)}</span>
                <span className="script-chart-pct">{pct}%</span>
              </div>
            </div>
          );
        })}
      </div>

      <InfoCallout icon="📊">
        <strong>{num(total)}</strong> total outputs across{" "}
        <strong>{num(d.tx_count)}</strong> transactions.
        {(summary.p2wpkh || summary.p2tr) && (
          <> SegWit (P2WPKH + P2TR) accounts for{" "}
            <strong>{segwitPct}%</strong> of outputs.
          </>
        )}
      </InfoCallout>
    </section>
  );
}
