import Tooltip from "./Tooltip";
import { SectionHeader } from "./TxPrimitives";
import { sats, truncate } from "./txHelpers";

export default function StepCost({ d }) {
  const savings   = d.segwit_savings;
  const legacyWu  = savings?.weight_if_legacy ?? d.weight;
  const actualWu  = d.weight;
  const savedPct  = savings?.savings_pct ?? 0;
  const actualPct = 100 - savedPct;

  return (
    <section className="tx-section story-step">
      <SectionHeader step="03" icon="💰" title="What Did It Cost?"
        subtitle="Fee, size, and the SegWit discount explained" />

      {/* Stats grid */}
      <div className="cost-summary-grid">
        {[
          { label: <Tooltip term="fee">Fee</Tooltip>,       value: `${sats(d.fee_sats)} sats`, sub: "paid to miner" },
          { label: <Tooltip term="fee">Fee Rate</Tooltip>,  value: `${d.fee_rate_sat_vb} sat/vB`, sub: "cost per virtual byte" },
          { label: <Tooltip term="vbytes">vBytes</Tooltip>, value: d.vbytes, sub: "virtual size" },
          { label: <Tooltip term="weight">Weight</Tooltip>, value: `${d.weight} wu`, sub: "raw weight units" },
          { label: "Bytes",                                  value: `${d.size_bytes} B`, sub: "raw size on disk" },
          { label: "Version",                                value: `v${d.version}`, sub: "transaction version" },
        ].map(({ label, value, sub }) => (
          <div key={sub} className="cost-stat">
            <span className="cost-stat-val">{value}</span>
            <span className="cost-stat-label">{label}</span>
            <span className="cost-stat-sub">{sub}</span>
          </div>
        ))}
      </div>

      {/* SegWit weight visualisation */}
      <div className="segwit-viz-box">
        <p className="segwit-viz-title">
          ⚡ <Tooltip term="segwit">SegWit</Tooltip> Weight Discount
        </p>
        <p className="segwit-viz-prose">
          {d.segwit
            ? `Because this is a SegWit transaction, its witness (signature) data is counted at ¼ weight. As a legacy transaction it would weigh ${legacyWu} wu — it actually weighs ${actualWu} wu, saving ${savedPct}%.`
            : "This is a legacy transaction. Upgrading to a SegWit address type would reduce its weight and fees."}
        </p>
        <div className="weight-compare">
          <div className="weight-bar-wrap">
            <p className="weight-bar-label">Legacy (hypothetical) — {legacyWu} wu</p>
            <div className="weight-bar weight-bar--legacy">
              <div className="weight-bar-fill" style={{ width: "100%" }}>
                <span className="weight-bar-text">{legacyWu} wu</span>
              </div>
            </div>
          </div>
          <div className="weight-bar-wrap">
            <p className="weight-bar-label">Actual ({d.segwit ? "SegWit" : "Legacy"}) — {actualWu} wu</p>
            <div className="weight-bar weight-bar--actual">
              <div className="weight-bar-fill weight-bar-fill--actual" style={{ width: `${actualPct}%` }}>
                <span className="weight-bar-text">{actualWu} wu</span>
              </div>
              {d.segwit && savedPct > 0 && (
                <div className="weight-bar-saved" style={{ width: `${savedPct}%` }}>
                  <span className="weight-bar-text weight-bar-text--saved">saved {savedPct}%</span>
                </div>
              )}
            </div>
          </div>
        </div>
        {d.segwit && savings && (
          <div className="weight-stats-row">
            <span>Non-witness bytes: <strong>{savings.non_witness_bytes}</strong></span>
            <span>Witness bytes (discounted ×¼): <strong>{savings.witness_bytes}</strong></span>
          </div>
        )}
      </div>

      {/* TXID vs wTXID */}
      {d.segwit && (
        <div className="id-compare-box">
          <p className="id-compare-title">🔑 TXID vs wTXID — What Changed with SegWit?</p>
          <p className="id-compare-prose">
            In legacy transactions, the <Tooltip term="txid">TXID</Tooltip> included signatures —
            which meant someone could subtly alter a signature (without invalidating it) and produce
            a different TXID for the same payment. SegWit fixed this by moving signatures out of the
            TXID calculation. The <Tooltip term="wtxid">wTXID</Tooltip> is the version that does
            include witness data.
          </p>
          <div className="id-compare-grid">
            <div className="id-box">
              <span className="id-box-label">TXID</span>
              <span className="id-box-val mono">{truncate(d.txid, 38)}</span>
              <span className="id-box-desc">Hashes everything except witness data</span>
            </div>
            <div className="id-box id-box--wtxid">
              <span className="id-box-label">wTXID</span>
              <span className="id-box-val mono">{truncate(d.wtxid ?? d.txid, 38)}</span>
              <span className="id-box-desc">Hashes all data including witness</span>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
