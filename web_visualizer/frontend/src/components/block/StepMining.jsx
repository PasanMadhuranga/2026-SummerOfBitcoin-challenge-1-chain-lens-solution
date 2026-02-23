import { SectionHeader } from "../transaction/TxPrimitives";
import Tooltip from "../transaction/Tooltip";
import { num } from "./blockHelpers";

export default function StepMining({ d }) {
  const h = d.block_header;

  return (
    <section className="blk-section story-step">
      <SectionHeader
        step="02" icon="⛏"
        title="How Was This Block Mined?"
        subtitle="Proof of work, the Merkle tree, and what makes a block valid"
      />

      <p className="story-prose">
        To add a block to the blockchain, a miner must find a{" "}
        <Tooltip term="nonce">nonce</Tooltip> — a number that, when included in the block
        header and hashed, produces a result below the{" "}
        <Tooltip term="bits">difficulty target</Tooltip>. This requires trillions of attempts
        and is what gives Bitcoin its security.
      </p>

      {/* PoW flow diagram */}
      <div className="mining-diagram">
        <div className="mining-node mining-node--header">
          <p className="mining-node-icon">📋</p>
          <p className="mining-node-title">Block Header</p>
          <p className="mining-node-desc">Version + Prev hash + Merkle root + Time + Bits</p>
        </div>

        <div className="mining-arrow-wrap">
          <div className="mining-arrow" />
          <p className="mining-arrow-label">try nonces<br />0…4 billion</p>
        </div>

        <div className="mining-node mining-node--hash">
          <p className="mining-node-icon">🔁</p>
          <p className="mining-node-title">SHA256²</p>
          <p className="mining-node-desc">Hash header + nonce billions of times</p>
        </div>

        <div className="mining-arrow-wrap">
          <div className="mining-arrow mining-arrow--green" />
          <p className="mining-arrow-label mining-arrow-label--green">hash &lt; target ✓</p>
        </div>

        <div className="mining-node mining-node--found">
          <p className="mining-node-icon">🏆</p>
          <p className="mining-node-title">Block Found!</p>
          <p className="mining-node-desc">Valid hash broadcasts to network</p>
        </div>
      </div>

      {/* Merkle root explainer */}
      <div className="merkle-box">
        <p className="merkle-title">
          🌳 <Tooltip term="merkleroot">Merkle Root</Tooltip>
          {" "}—{" "}
          <span style={{ color: h.merkle_root_valid ? "#34d399" : "#f87171" }}>
            {h.merkle_root_valid ? "✓ Valid" : "✗ Invalid"}
          </span>
        </p>
        <p className="merkle-prose">
          All {num(d.tx_count)} transactions are hashed in pairs, recursively, until a single
          root hash remains. If any transaction changes, the root changes — and the block
          becomes invalid.
        </p>
        <div className="merkle-hash-row">
          <span className="merkle-hash-label">Root</span>
          <span className="merkle-hash-val mono">{h.merkle_root}</span>
        </div>
      </div>
    </section>
  );
}
