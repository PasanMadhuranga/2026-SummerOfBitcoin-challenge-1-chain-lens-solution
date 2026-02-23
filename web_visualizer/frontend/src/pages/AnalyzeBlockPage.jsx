import { useLocation, useNavigate } from "react-router-dom";
import BlockAnalysisView from "../components/block/BlockAnalysisView";
import "./AnalyzeBlockPage.css";

export default function AnalyzeBlockPage() {
  const { state } = useLocation();
  const navigate  = useNavigate();
  const d         = state?.data;

  // ── No data guard ────────────────────────────────────────────
  if (!d) return (
    <div className="error-page">
      <div className="bg-noise" /><div className="bg-radial" />
      <div className="error-page-inner">
        <span className="error-big-icon">⚠️</span>
        <h2 className="error-page-title">No Block Data</h2>
        <p className="error-page-msg">Navigate here from the Block upload page.</p>
        <button className="back-btn-lg" onClick={() => navigate("/block")}>
          ← Back to Upload
        </button>
      </div>
    </div>
  );

  return (
    <>
      <div className="bg-noise" /><div className="bg-radial" />
      <main className="blk-analyze-page">

        {/* ── Header ── */}
        <header className="analyze-header anim-fade-down">
          <button className="back-btn" onClick={() => navigate("/block")}>← Back</button>
          <div className="analyze-title-wrap">
            <div className="blk-page-badge">⬡</div>
            <div>
              <h1 className="analyze-title">Block Analysis</h1>
              <p className="analyze-subtitle">{d.block_header.block_hash}</p>
            </div>
          </div>
        </header>

        {/* ── All 5 steps + nav ── */}
        <BlockAnalysisView d={d} showNav={true} />

        <p className="analyze-footer">ChainLens · Bitcoin Education Platform</p>
      </main>
    </>
  );
}
