import Tooltip from "./Tooltip";
import { ScriptBadge, SectionHeader, TechDetails } from "./TxPrimitives";
import { sats, truncate } from "./txHelpers";

export default function StepValueFlow({ d }) {
  const feePct = d.total_input_sats > 0
    ? ((d.fee_sats / d.total_input_sats) * 100).toFixed(1) : 0;

  return (
    <section className="tx-section story-step">
      <SectionHeader step="02" icon="💸" title="Who Paid Whom?"
        subtitle="Value flows in on the left, out on the right. The red slice at the bottom is the miner's fee." />

      <div className="flow-diagram-v2">
        {/* Inputs */}
        <div className="flow-col-v2">
          <p className="flow-col-label-v2">
            <Tooltip term="input">Inputs</Tooltip>
            <span className="flow-col-total">{sats(d.total_input_sats)} sats in</span>
          </p>
          {d.vin.map((inp, i) => (
            <div key={i} className="flow-node-v2 flow-node-v2--input">
              <div className="flow-node-v2-header">
                <ScriptBadge type={inp.script_type} />
                <span className="flow-node-v2-val">{sats(inp.prevout?.value_sats)}</span>
              </div>
              <p className="flow-node-v2-addr" title={inp.address}>{truncate(inp.address, 26)}</p>
              <TechDetails label="Show input details">
                <div className="tech-row"><span>TXID</span><span className="mono">{truncate(inp.txid, 36)}</span></div>
                <div className="tech-row"><span>Output index (vout)</span><span className="mono">{inp.vout}</span></div>
                <div className="tech-row"><span>nSequence</span><span className="mono">{inp.sequence}</span></div>
                {inp.witness?.length > 0 && (
                  <div className="tech-row tech-row--col">
                    <span><Tooltip term="witness">Witness stack</Tooltip> ({inp.witness.length} items)</span>
                    {inp.witness.map((w, wi) => (
                      <span key={wi} className="mono small">[{wi}] {truncate(w, 44)}</span>
                    ))}
                  </div>
                )}
                {inp.script_sig_hex && (
                  <div className="tech-row"><span>Script Sig</span><span className="mono">{truncate(inp.script_sig_hex, 44)}</span></div>
                )}
                <div className="tech-row"><span>scriptPubKey (prevout)</span><span className="mono">{truncate(inp.prevout?.script_pubkey_hex, 44)}</span></div>
              </TechDetails>
            </div>
          ))}
        </div>

        {/* Center connector */}
        <div className="flow-center-v2">
          <div className="flow-connector-lines">
            {d.vin.map((_, i) => <div key={i} className="fline fline--in" />)}
          </div>
          <div className="flow-tx-hex">
            <span className="flow-tx-btc">₿</span>
            <span className="flow-tx-word">TX</span>
            <span className="flow-tx-fee-label">
              <Tooltip term="fee">fee</Tooltip>
              <br />{sats(d.fee_sats)} sats
            </span>
          </div>
          <div className="flow-connector-lines">
            {d.vout.map((_, i) => <div key={i} className="fline fline--out" />)}
            <div className="fline fline--fee" />
          </div>
        </div>

        {/* Outputs */}
        <div className="flow-col-v2">
          <p className="flow-col-label-v2">
            <Tooltip term="output">Outputs</Tooltip>
            <span className="flow-col-total">{sats(d.total_output_sats)} sats out</span>
          </p>
          {d.vout.map((out) => (
            <div key={out.n} className="flow-node-v2 flow-node-v2--output">
              <div className="flow-node-v2-header">
                <ScriptBadge type={out.script_type} />
                <span className="flow-node-v2-val">{sats(out.value_sats)}</span>
              </div>
              <p className="flow-node-v2-addr" title={out.address}>{truncate(out.address, 26)}</p>
              <TechDetails label="Show output details">
                <div className="tech-row"><span>Index (n)</span><span className="mono">{out.n}</span></div>
                <div className="tech-row"><span>scriptPubKey</span><span className="mono">{truncate(out.script_pubkey_hex, 44)}</span></div>
                <div className="tech-row"><span>ASM</span><span className="mono small">{truncate(out.script_asm, 54)}</span></div>
              </TechDetails>
            </div>
          ))}

          {/* Fee node */}
          <div className="flow-node-v2 flow-node-v2--fee">
            <div className="flow-node-v2-header">
              <span className="fee-badge">⛏ Miner Fee</span>
              <span className="flow-node-v2-val fee-val">{sats(d.fee_sats)}</span>
            </div>
            <p className="flow-node-v2-addr">
              {feePct}% of inputs — not assigned to any address
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
