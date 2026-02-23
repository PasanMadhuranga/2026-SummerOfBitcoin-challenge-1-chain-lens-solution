import Tooltip from "./Tooltip";
import { ScriptBadge, InfoCallout, SectionHeader } from "./TxPrimitives";
import { scriptColor, scriptPlainName } from "./txHelpers";

export default function StepScripts({ d }) {
  const inputTypes  = [...new Set(d.vin.map(i => i.script_type).filter(Boolean))];
  const outputTypes = [...new Set(d.vout.map(o => o.script_type).filter(Boolean))];
  const allTypes    = [...new Set([...inputTypes, ...outputTypes])];

  const SCRIPT_INFO = [
    { type: "p2pkh",     emoji: "🏛️", prefix: "1…",    era: "Legacy",  desc: "Classic Bitcoin. Requires a signature matching a hashed public key." },
    { type: "p2sh",      emoji: "📦", prefix: "3…",    era: "Legacy",  desc: "Wraps complex conditions (like multisig) in a hash. Recipient reveals the script when spending." },
    { type: "p2wpkh",    emoji: "⚡", prefix: "bc1q…", era: "SegWit",  desc: "Native SegWit P2PKH upgrade. Same security, witness data stored separately — cheaper fees." },
    { type: "p2wsh",     emoji: "🔐", prefix: "bc1q…", era: "SegWit",  desc: "SegWit multisig. Like P2SH but with witness data separated — more efficient." },
    { type: "p2tr",      emoji: "🌿", prefix: "bc1p…", era: "Taproot", desc: "Newest type. Hides spending conditions inside a key — cheapest, most private." },
    { type: "op_return", emoji: "📝", prefix: "—",     era: "Data",    desc: "Not spendable — just data burned into the blockchain. Used to embed metadata." },
  ];

  return (
    <section className="tx-section story-step">
      <SectionHeader step="04" icon="🔐" title="Scripts & Address Types"
        subtitle="How coins are locked — and how they're unlocked" />

      <p className="section-prose">
        Every Bitcoin output is locked with a <em>script</em> — a tiny program defining the
        conditions for spending. The address type tells you what kind of key is needed to unlock it.
        Hover or tap any badge below for a plain-English explanation.
      </p>

      <div className="script-type-grid">
        {SCRIPT_INFO.map(({ type, emoji, prefix, era, desc }) => {
          const active = allTypes.includes(type);
          const color  = scriptColor(type);
          return (
            <div key={type}
              className={`script-type-card ${active ? "script-type-card--active" : "script-type-card--dim"}`}
              style={active ? { borderColor: color + "55" } : {}}
            >
              <div className="stc-top">
                <span className="stc-emoji">{emoji}</span>
                <Tooltip term={type}>
                  <span className="stc-badge" style={{ color, background: color + "18", borderColor: color + "44" }}>
                    {scriptPlainName(type)}
                  </span>
                </Tooltip>
                <span className="stc-era">{era}</span>
              </div>
              <p className="stc-prefix">{prefix}</p>
              <p className="stc-desc">{desc}</p>
              {active && <div className="stc-used-pill" style={{ background: color, color: "#080C12" }}>Used in this TX</div>}
            </div>
          );
        })}
      </div>

      {/* Unlock diagram */}
      <div className="unlock-diagram">
        <p className="diagram-title">How a Coin Gets Unlocked (P2PKH Example)</p>
        <div className="diagram-flow">
          <div className="diagram-node diagram-node--prev">
            <div className="dnode-icon">🔒</div>
            <p className="dnode-title">Previous Output</p>
            <p className="dnode-desc">Locked 1 BTC to Alice's address. Only her key can open it.</p>
          </div>
          <div className="diagram-arrow-wrap">
            <div className="diagram-arrow" />
            <p className="diagram-arrow-label">Alice signs with<br />her private key</p>
          </div>
          <div className="diagram-node diagram-node--verify">
            <div className="dnode-icon">🔍</div>
            <p className="dnode-title">Nodes Verify</p>
            <p className="dnode-desc">Does her signature match the hash in the output?</p>
          </div>
          <div className="diagram-arrow-wrap">
            <div className="diagram-arrow diagram-arrow--green" />
            <p className="diagram-arrow-label diagram-arrow-label--green">✓ Match → unlocked</p>
          </div>
          <div className="diagram-node diagram-node--unlock">
            <div className="dnode-icon">🔓</div>
            <p className="dnode-title">Coins Unlocked</p>
            <p className="dnode-desc">Alice's coins flow to the new outputs.</p>
          </div>
        </div>
      </div>

      <InfoCallout icon="📜">
        This transaction uses <strong>{outputTypes.map(scriptPlainName).join(", ")}</strong> output
        script{outputTypes.length > 1 ? "s" : ""} and{" "}
        <strong>{inputTypes.map(scriptPlainName).join(", ")}</strong> input
        script{inputTypes.length > 1 ? "s" : ""}.
      </InfoCallout>
    </section>
  );
}
