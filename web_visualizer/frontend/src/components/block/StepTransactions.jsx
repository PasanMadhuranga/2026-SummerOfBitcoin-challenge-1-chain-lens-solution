import { useState } from "react";
import { SectionHeader } from "../transaction/TxPrimitives";
import TxAnalysisView from "../transaction/TxAnalysisView";
import { sats, truncate } from "../transaction/txHelpers";
import { num } from "./blockHelpers";

const PAGE_SIZE = 25;

// ── TxRow ─────────────────────────────────────────────────────
// Summary bar that expands into a full TxAnalysisView panel.
function TxRow({ tx, index }) {
  const [open, setOpen] = useState(false);
  const isCoinbase = index === 0;
  const idPrefix   = `blk-tx-${index}-`;

  return (
    <div
      className={[
        "tx-row",
        isCoinbase ? "tx-row--coinbase" : "",
        open       ? "tx-row--open"     : "",
      ].filter(Boolean).join(" ")}
    >
      {/* ── Collapsed summary row ── */}
      <button className="tx-row-header" onClick={() => setOpen(o => !o)}>
        <div className="tx-row-left">
          <span className="tx-row-idx">#{index}</span>
          {isCoinbase && <span className="coinbase-pill">COINBASE</span>}
          <span className="tx-row-txid mono">{truncate(tx.txid, 32)}</span>
        </div>

        <div className="tx-row-right">
          {tx.segwit && (
            <span className="tx-row-tag tx-row-tag--segwit">SegWit</span>
          )}
          <span className="tx-row-stat">{tx.vin?.length ?? 0} in</span>
          <span className="tx-row-sep">·</span>
          <span className="tx-row-stat">{tx.vout?.length ?? 0} out</span>
          <span className="tx-row-sep">·</span>
          <span className="tx-row-stat">{tx.vbytes ?? "—"} vB</span>
          {tx.fee_sats != null && (
            <>
              <span className="tx-row-sep">·</span>
              <span className="tx-row-fee">{sats(tx.fee_sats)} sats</span>
            </>
          )}
          <span className="tx-row-chevron">{open ? "▾" : "▸"}</span>
        </div>
      </button>

      {/* ── Expanded full-analysis panel ── */}
      {open && (
        <div className="tx-row-analysis">
          <TxAnalysisView d={tx} showNav={false} idPrefix={idPrefix} />
        </div>
      )}
    </div>
  );
}

// ── StepTransactions ──────────────────────────────────────────
export default function StepTransactions({ d }) {
  const [page, setPage] = useState(0);
  const txs   = d.transactions ?? [];
  const total = txs.length;
  const pages = Math.ceil(total / PAGE_SIZE);
  const slice = txs.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  return (
    <section className="blk-section story-step">
      <SectionHeader
        step="05" icon="📋"
        title="Transactions"
        subtitle={`All ${num(total)} transactions — click any row to expand full analysis`}
      />

      <div className="tx-list">
        {slice.map((tx, i) => (
          <TxRow
            key={tx.txid ?? i}
            tx={tx}
            index={page * PAGE_SIZE + i}
          />
        ))}
      </div>

      {pages > 1 && (
        <div className="tx-pagination">
          <button
            className="tx-page-btn"
            disabled={page === 0}
            onClick={() => setPage(p => p - 1)}
          >
            ← Prev
          </button>
          <span className="tx-page-info">
            Page {page + 1} of {pages} · showing {slice.length} of {num(total)}
          </span>
          <button
            className="tx-page-btn"
            disabled={page >= pages - 1}
            onClick={() => setPage(p => p + 1)}
          >
            Next →
          </button>
        </div>
      )}
    </section>
  );
}
