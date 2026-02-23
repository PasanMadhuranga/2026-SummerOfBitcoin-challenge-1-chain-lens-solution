import Tooltip from "./Tooltip";
import { SectionHeader } from "./TxPrimitives";
import { warningDesc } from "./txHelpers";

export default function StepWhatHappened({ d }) {
  const networkColors = { mainnet: "#F7931A", testnet: "#a78bfa", regtest: "#60a5fa" };
  const nc = networkColors[d.network] ?? "#F7931A";

  return (
    <section className="tx-section story-step">
      <SectionHeader step="01" icon="📖" title="What Happened?"
        subtitle="A plain-English summary of this transaction" />

      <p className="story-prose">
        This is a <strong>{d.segwit ? "SegWit" : "Legacy"}</strong> Bitcoin transaction on{" "}
        <span className="network-pill" style={{ color: nc, borderColor: nc + "55", background: nc + "12" }}>
          {d.network}
        </span>.
        It spends <strong>{d.vin.length} {d.vin.length === 1 ? "input" : "inputs"}</strong> — coins
        that were previously received — and creates{" "}
        <strong>{d.vout.length} new {d.vout.length === 1 ? "output" : "outputs"}</strong> — new coins
        sent to recipients.
      </p>
      <p className="story-prose">
        Think of it like cashing a cheque: you hand in old coins (<Tooltip term="input">inputs</Tooltip>)
        and receive new ones (<Tooltip term="output">outputs</Tooltip>). A small slice — the{" "}
        <Tooltip term="fee">fee</Tooltip> — goes to the miner who processes it.
      </p>

      <div className="at-a-glance">
        <div className="glance-pill glance-pill--blue">
          <span className="glance-num">{d.vin.length}</span>
          <span className="glance-lbl">Input{d.vin.length !== 1 ? "s" : ""}</span>
        </div>
        <div className="glance-arrow">→</div>
        <div className="glance-pill glance-pill--gold">
          <span className="glance-num">₿</span>
          <span className="glance-lbl">TX</span>
        </div>
        <div className="glance-arrow">→</div>
        <div className="glance-pill glance-pill--green">
          <span className="glance-num">{d.vout.length}</span>
          <span className="glance-lbl">Output{d.vout.length !== 1 ? "s" : ""}</span>
        </div>
      </div>

      <div className="txid-block">
        <div className="txid-row">
          <span className="txid-label"><Tooltip term="txid">TXID</Tooltip></span>
          <span className="txid-value">{d.txid}</span>
        </div>
        {d.wtxid && d.wtxid !== d.txid && (
          <div className="txid-row">
            <span className="txid-label"><Tooltip term="wtxid">wTXID</Tooltip></span>
            <span className="txid-value">{d.wtxid}</span>
          </div>
        )}
      </div>

      {d.warnings?.length > 0 && (
        <div className="warnings-box">
          <p className="warnings-title">⚠️ Heads Up</p>
          {d.warnings.map((w, i) => (
            <div key={i} className="warning-item">
              <span className="warning-code">{w.code}</span>
              <span className="warning-desc">{warningDesc(w.code)}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
