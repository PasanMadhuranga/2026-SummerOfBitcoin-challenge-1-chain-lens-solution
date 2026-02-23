import { SectionHeader, TechDetails } from "../transaction/TxPrimitives";
import Tooltip from "../transaction/Tooltip";
import { sats, truncate } from "../transaction/txHelpers";
import { num, tsToDate } from "./blockHelpers";

export default function StepOverview({ d }) {
  const h = d.block_header;

  return (
    <section className="blk-section story-step">
      <SectionHeader
        step="01" icon="⬡"
        title="Block Overview"
        subtitle="The block header and high-level summary"
      />

      {/* Summary stat grid */}
      <div className="blk-stat-grid">
        {[
          { label: "Block Hash",   value: truncate(h.block_hash, 20), full: h.block_hash, mono: true },
          { label: "Transactions", value: num(d.tx_count),            sub: "total txs" },
          { label: "Total Weight", value: `${num(d.block_stats.total_weight)} wu`, sub: "of 4,000,000 max" },
          { label: "Total Fees",   value: `${sats(d.block_stats.total_fees_sats)} sats`, sub: "paid to miner" },
          { label: "Avg Fee Rate", value: `${d.block_stats.avg_fee_rate_sat_vb} sat/vB`, sub: "average" },
          { label: "Version",      value: `0x${(h.version >>> 0).toString(16)}`, sub: `v${h.version}` },
          { label: "Timestamp",    value: tsToDate(h.timestamp), sub: `unix ${h.timestamp}`, wide: true },
        ].map(({ label, value, sub, mono, full, wide }) => (
          <div
            key={label}
            className={`blk-stat ${wide ? "blk-stat--wide" : ""}`}
            title={full ?? undefined}
          >
            <span className={`blk-stat-val ${mono ? "mono" : ""}`}>{value}</span>
            <span className="blk-stat-label">{label}</span>
            {sub && <span className="blk-stat-sub">{sub}</span>}
          </div>
        ))}
      </div>

      {/* Block weight fill bar */}
      <div className="weight-fill-box">
        <div className="weight-fill-header">
          <span className="weight-fill-label">Block Weight Usage</span>
          <span className="weight-fill-pct">
            {((d.block_stats.total_weight / 4_000_000) * 100).toFixed(1)}% of 4,000,000 wu limit
          </span>
        </div>
        <div className="weight-fill-track">
          <div
            className="weight-fill-bar"
            style={{ width: `${Math.min((d.block_stats.total_weight / 4_000_000) * 100, 100)}%` }}
          />
        </div>
      </div>

      {/* Full raw header */}
      <TechDetails label="Show full block header">
        <div className="tech-row">
          <span>Block Hash</span>
          <span className="mono">{h.block_hash}</span>
        </div>
        <div className="tech-row">
          <span>Prev Block Hash</span>
          <span className="mono">{h.prev_block_hash}</span>
        </div>
        <div className="tech-row">
          <span><Tooltip term="merkleroot">Merkle Root</Tooltip></span>
          <span className="mono">
            {h.merkle_root}
            <span style={{ marginLeft: "0.5rem", color: h.merkle_root_valid ? "#34d399" : "#f87171" }}>
              {h.merkle_root_valid ? "✓ valid" : "✗ invalid"}
            </span>
          </span>
        </div>
        <div className="tech-row">
          <span><Tooltip term="bits">Bits</Tooltip></span>
          <span className="mono">{h.bits}</span>
        </div>
        <div className="tech-row">
          <span><Tooltip term="nonce">Nonce</Tooltip></span>
          <span className="mono">{h.nonce}</span>
        </div>
        <div className="tech-row">
          <span>Version</span>
          <span className="mono">{h.version} (0x{(h.version >>> 0).toString(16)})</span>
        </div>
        <div className="tech-row">
          <span>Timestamp</span>
          <span className="mono">{h.timestamp} → {tsToDate(h.timestamp)}</span>
        </div>
      </TechDetails>
    </section>
  );
}
