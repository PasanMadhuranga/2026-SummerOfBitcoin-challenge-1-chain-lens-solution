import StepOverview     from "./StepOverview";
import StepMining       from "./StepMining";
import StepCoinbase     from "./StepCoinbase";
import StepScriptTypes  from "./StepScriptTypes";
import StepTransactions from "./StepTransactions";

const NAV_ITEMS = [
  { label: "Overview",     id: "blk-step-1" },
  { label: "Mining",       id: "blk-step-2" },
  { label: "Coinbase",     id: "blk-step-3" },
  { label: "Scripts",      id: "blk-step-4" },
  { label: "Transactions", id: "blk-step-5" },
];

export default function BlockAnalysisView({ d, showNav = true }) {
  function scrollTo(id) {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="blk-analysis-view">
      {showNav && (
        <nav className="story-nav anim-fade-up">
          {NAV_ITEMS.map(({ label, id }, i) => (
            <button
              key={id}
              className="story-nav-item"
              onClick={() => scrollTo(id)}
            >
              <span className="story-nav-num">0{i + 1}</span>
              <span className="story-nav-label">{label}</span>
            </button>
          ))}
        </nav>
      )}

      <div id="blk-step-1"><StepOverview     d={d} /></div>
      <div id="blk-step-2"><StepMining       d={d} /></div>
      <div id="blk-step-3"><StepCoinbase     d={d} /></div>
      <div id="blk-step-4"><StepScriptTypes  d={d} /></div>
      <div id="blk-step-5"><StepTransactions d={d} /></div>
    </div>
  );
}
