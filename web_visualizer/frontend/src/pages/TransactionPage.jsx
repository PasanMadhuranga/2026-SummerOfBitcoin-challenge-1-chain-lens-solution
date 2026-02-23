import { useState } from "react";
import { useNavigate } from "react-router-dom";
import PageBackground          from "../components/shared/PageBackground";
import PageHeader              from "../components/shared/PageHeader";
import InputCard               from "../components/shared/InputCard";
import InfoStrip               from "../components/shared/InfoStrip";
import TransactionFixtureInput from "../components/transaction/TransactionFixtureInput";
import "./TransactionPage.css";

const INFO_ITEMS = [
  { icon: "🔍", label: "Decode inputs & outputs" },
  { icon: "📊", label: "Visualize UTXO flow"     },
  { icon: "🔐", label: "Inspect scripts & witnesses" },
];

const FIELD_CHIPS = ["network", "raw_tx", "prevouts"];

export default function TransactionPage() {
  const navigate = useNavigate();

  const [value, setValue] = useState("");
  const [error, setError] = useState("");

  function handleAnalyze() {
    setError("");

    if (!value.trim()) {
      setError("Please paste a transaction fixture or load the default.");
      return;
    }

    let fixture;
    try {
      fixture = JSON.parse(value);
    } catch {
      setError("Invalid JSON — check your fixture and try again.");
      return;
    }

    navigate("/transaction/analysis", { state: { fixture } });
  }

  return (
    <>
      <PageBackground />

      <main className="tx-page">

        <PageHeader
          onBack={() => navigate("/")}
          badgeIcon="⛓"
          title="Transaction Mode"
          subtitle="Paste a raw transaction fixture to begin analysis"
        />

        <InputCard
          error={error}
          topContent={
            <TransactionFixtureInput
              value={value}
              onChange={(v) => { setValue(v); setError(""); }}
              onLoadDefault={() => setError("")}
            />
          }
          bottomContent={
            <>
              <div className="chip-row">
                {FIELD_CHIPS.map((f) => (
                  <span key={f} className="chip">{f}</span>
                ))}
              </div>
              <button className="analyze-btn" onClick={handleAnalyze}>
                <span className="analyze-btn-text">Analyze Transaction</span>
                <span className="analyze-btn-arrow">→</span>
              </button>
            </>
          }
        />

        <InfoStrip items={INFO_ITEMS} />

      </main>
    </>
  );
}
