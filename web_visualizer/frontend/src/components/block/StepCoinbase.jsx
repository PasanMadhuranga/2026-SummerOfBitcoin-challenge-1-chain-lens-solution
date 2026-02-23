import { SectionHeader, TechDetails } from "../transaction/TxPrimitives";
import Tooltip from "../transaction/Tooltip";
import { sats, truncate } from "../transaction/txHelpers";
import { num } from "./blockHelpers";

export default function StepCoinbase({ d }) {
  const cb          = d.coinbase;
  const subsidySats = cb.total_output_sats - d.block_stats.total_fees_sats;

  return (
    <section className="blk-section story-step">
      <SectionHeader
        step="03" icon="🪙"
        title="Coinbase Transaction"
        subtitle="How new Bitcoin is created and fees are collected"
      />

      <p className="story-prose">
        The <Tooltip term="coinbase">coinbase</Tooltip> is always the first transaction in a
        block. Unlike all others, it has no inputs — it mints new Bitcoin as the block reward,
        and also sweeps up all <Tooltip term="fee">fees</Tooltip> paid by every other
        transaction.
      </p>

      {/* Subsidy + Fees = Reward breakdown */}
      <div className="coinbase-breakdown">
        <div className="cb-stat cb-stat--reward">
          <span className="cb-stat-icon">🆕</span>
          <div>
            <p className="cb-stat-val">{sats(subsidySats)} sats</p>
            <p className="cb-stat-label">Block Subsidy</p>
            <p className="cb-stat-desc">New Bitcoin minted by protocol</p>
          </div>
        </div>

        <div className="cb-plus">+</div>

        <div className="cb-stat cb-stat--fees">
          <span className="cb-stat-icon">⛽</span>
          <div>
            <p className="cb-stat-val">{sats(d.block_stats.total_fees_sats)} sats</p>
            <p className="cb-stat-label">Transaction Fees</p>
            <p className="cb-stat-desc">Collected from {num(d.tx_count - 1)} transactions</p>
          </div>
        </div>

        <div className="cb-equals">=</div>

        <div className="cb-stat cb-stat--total">
          <span className="cb-stat-icon">💰</span>
          <div>
            <p className="cb-stat-val">{sats(cb.total_output_sats)} sats</p>
            <p className="cb-stat-label">Miner Reward</p>
            <p className="cb-stat-desc">Total coinbase output value</p>
          </div>
        </div>
      </div>

      <TechDetails label="Show coinbase script details">
        <div className="tech-row">
          <span>BIP34 Height</span>
          <span className="mono">{cb.bip34_height ?? "—"}</span>
        </div>
        <div className="tech-row">
          <span>Coinbase Script (hex)</span>
          <span className="mono small">
            {cb.coinbase_script_hex ? truncate(cb.coinbase_script_hex, 60) : "—"}
          </span>
        </div>
      </TechDetails>
    </section>
  );
}
