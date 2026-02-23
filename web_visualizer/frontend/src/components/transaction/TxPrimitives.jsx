import { useState } from "react";
import Tooltip from "./Tooltip";
import { scriptColor, scriptPlainName } from "./txHelpers";

export function ScriptBadge({ type }) {
  const color = scriptColor(type);
  const name  = scriptPlainName(type);
  return (
    <Tooltip term={type}>
      <span
        className="script-badge"
        style={{ color, borderColor: color + "55", background: color + "11" }}
      >
        {name}
      </span>
    </Tooltip>
  );
}

export function InfoCallout({ icon, children, variant = "gold" }) {
  return (
    <div className={`info-callout info-callout--${variant}`}>
      <span className="info-callout-icon">{icon}</span>
      <span>{children}</span>
    </div>
  );
}

export function SectionHeader({ step, icon, title, subtitle }) {
  return (
    <div className="section-header">
      {step && <div className="section-step">{step}</div>}
      <div className="section-icon-wrap">{icon}</div>
      <div>
        <h2 className="section-title">{title}</h2>
        {subtitle && <p className="section-subtitle">{subtitle}</p>}
      </div>
    </div>
  );
}

export function TechDetails({ label = "Show technical details", children }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="tech-details">
      <button className="tech-toggle" onClick={() => setOpen(o => !o)}>
        <span className="tech-toggle-icon">{open ? "▾" : "▸"}</span>
        {open ? "Hide technical details" : label}
      </button>
      {open && <div className="tech-body">{children}</div>}
    </div>
  );
}
