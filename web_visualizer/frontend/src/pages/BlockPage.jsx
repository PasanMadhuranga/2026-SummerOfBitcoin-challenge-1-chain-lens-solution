import { useState } from "react";
import { useNavigate } from "react-router-dom";
import PageBackground   from "../components/shared/PageBackground";
import PageHeader       from "../components/shared/PageHeader";
import InputCard        from "../components/shared/InputCard";
import InfoStrip        from "../components/shared/InfoStrip";
import BlockFileUploader from "../components/block/BlockFileUploader";
import LoadingOverlay   from "../components/LoadingOverlay";
import "./BlockPage.css";

const INFO_ITEMS = [
  { icon: "⛏", label: "Decode block header"       },
  { icon: "📊", label: "Analyse all transactions"  },
  { icon: "🪙", label: "Inspect coinbase & fees"   },
];

const FILE_CHIPS = ["blk*.dat", "rev*.dat", "xor.dat"];

export default function BlockPage() {
  const navigate = useNavigate();

  const [blkFile, setBlkFile] = useState(null);
  const [revFile, setRevFile] = useState(null);
  const [xorFile, setXorFile] = useState(null);
  const [error,   setError]   = useState("");
  const [loading, setLoading] = useState(false);

  const allReady = !!blkFile;

  async function handleAnalyze() {
    setError("");

    if (!blkFile || !revFile || !xorFile) {
      setError("Please upload all required files: blk*.dat, rev*.dat, and xor.dat.");
      return;
    }

    setLoading(true);
    try {
      const form = new FormData();
      form.append("blk", blkFile);
      if (revFile) form.append("rev", revFile);
      if (xorFile) form.append("xor", xorFile);

      const res = await fetch('/api/analyze/block', {
        method: "POST",
        body: form,
      });
      console.log("API response:", res);
      if (!res.ok) throw new Error(`Server error: ${res.status}`);
      const data = await res.json();
      if (!data.ok) throw new Error(data.error.message ?? "Block analysis failed");

      navigate("/block/analysis", { state: { data } });
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      {loading && <LoadingOverlay label="Parsing Block" sub="Reading .dat files…" />}

      <PageBackground />

      <main className="tx-page">

        <PageHeader
          onBack={() => navigate("/")}
          badgeIcon="⬡"
          title="Block Mode"
          subtitle="Upload raw block files to analyse a full Bitcoin block"
        />

        <InputCard
          error={error}
          topContent={
            <div className="blk-card-top-row">
              <div>
                <p className="card-label">Block File Upload</p>
                <p className="card-hint">Binary .dat format · Bitcoin Core block files</p>
              </div>
            </div>
          }
          bottomContent={
            <>
              <div className="chip-row">
                {FILE_CHIPS.map((f) => (
                  <span key={f} className="chip">{f}</span>
                ))}
              </div>
              <button
                className={`analyze-btn ${!allReady ? "analyze-btn--disabled" : ""}`}
                onClick={handleAnalyze}
                disabled={!allReady}
              >
                <span className="analyze-btn-text">Analyze Block</span>
                <span className="analyze-btn-arrow">→</span>
              </button>
            </>
          }
        >
          <BlockFileUploader
            blkFile={blkFile} revFile={revFile} xorFile={xorFile}
            onBlk={setBlkFile} onRev={setRevFile} onXor={setXorFile}
          />
        </InputCard>

        <InfoStrip items={INFO_ITEMS} />

      </main>
    </>
  );
}
