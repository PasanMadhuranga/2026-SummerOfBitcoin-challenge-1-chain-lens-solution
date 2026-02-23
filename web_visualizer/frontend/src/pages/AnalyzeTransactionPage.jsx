import { useEffect, useState, useRef } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import LoadingOverlay from "../components/LoadingOverlay";
import TxAnalysisView from "../components/transaction/TxAnalysisView";
import "./AnalyzeTransactionPage.css";

export default function AnalyzeTransactionPage() {
  const { state } = useLocation();
  const navigate  = useNavigate();
  const fixture   = state?.fixture;

  const [data,    setData]    = useState(null);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState("");
  const abortRef = useRef(null);

  useEffect(() => {
    if (!fixture) { navigate("/transaction"); return; }
    const controller = new AbortController();
    abortRef.current = controller;

    async function analyze() {
      try {
        const res = await fetch('/api/analyze/tx', {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(fixture),
          signal: controller.signal,
        });
        if (!res.ok) throw new Error(`Server error: ${res.status}`);
        const json = await res.json();
        if (!json.ok) throw new Error(json.error.message ?? "Analysis failed");
        setData(json);
      } catch (err) {
        if (err.name !== "AbortError") setError(err.message);
      } finally {
        setLoading(false);
      }
    }

    analyze();
    return () => controller.abort();
  }, [fixture, navigate]);

  if (loading) return <LoadingOverlay />;

  if (error) return (
    <div className="error-page">
      <div className="bg-noise" /><div className="bg-radial" />
      <div className="error-page-inner">
        <span className="error-big-icon">⚠️</span>
        <h2 className="error-page-title">Analysis Failed</h2>
        <p className="error-page-msg">{error}</p>
        <button className="back-btn-lg" onClick={() => navigate("/transaction")}>← Back to Input</button>
      </div>
    </div>
  );

  if (!data) return null;

  return (
    <>
      <div className="bg-noise" /><div className="bg-radial" />
      <main className="analyze-page">

        <header className="analyze-header anim-fade-down">
          <button className="back-btn" onClick={() => navigate("/transaction")}>← Back</button>
          <div className="analyze-title-wrap">
            <div className="tx-badge">⛓</div>
            <div>
              <h1 className="analyze-title">Transaction Analysis</h1>
              <p className="analyze-subtitle">{data.txid}</p>
            </div>
          </div>
        </header>

        <TxAnalysisView d={data} showNav={true} />

        <p className="analyze-footer">ChainLens · Bitcoin Education Platform</p>
      </main>
    </>
  );
}
