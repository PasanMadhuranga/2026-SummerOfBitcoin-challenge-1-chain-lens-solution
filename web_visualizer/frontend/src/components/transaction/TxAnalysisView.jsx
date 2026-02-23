import StepWhatHappened from "./StepWhatHappened";
import StepValueFlow    from "./StepValueFlow";
import StepCost         from "./StepCost";
import StepScripts      from "./StepScripts";
import StepRisk         from "./StepRisk";
import StepNetwork      from "./StepNetwork";

const NAV_ITEMS = [
  { label: "What Happened?", key: "step-1" },
  { label: "Value Flow",     key: "step-2" },
  { label: "Cost & Size",    key: "step-3" },
  { label: "Scripts",        key: "step-4" },
  { label: "Risks",          key: "step-5" },
  { label: "Network",        key: "step-6" },
];

export default function TxAnalysisView({ d, showNav = true, idPrefix = "" }) {
  function scrollTo(key) {
    const el = document.getElementById(idPrefix + key);
    el?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="tx-analysis-view">
      {showNav && (
        <nav className="story-nav">
          {NAV_ITEMS.map(({ label, key }, i) => (
            <button key={key} className="story-nav-item" onClick={() => scrollTo(key)}>
              <span className="story-nav-num">0{i + 1}</span>
              <span className="story-nav-label">{label}</span>
            </button>
          ))}
        </nav>
      )}

      <div id={idPrefix + "step-1"}><StepWhatHappened d={d} /></div>
      <div id={idPrefix + "step-2"}><StepValueFlow    d={d} /></div>
      <div id={idPrefix + "step-3"}><StepCost         d={d} /></div>
      <div id={idPrefix + "step-4"}><StepScripts      d={d} /></div>
      <div id={idPrefix + "step-5"}><StepRisk         d={d} /></div>
      <div id={idPrefix + "step-6"}><StepNetwork      network={d.network} /></div>
    </div>
  );
}
