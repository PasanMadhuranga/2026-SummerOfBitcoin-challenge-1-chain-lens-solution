// ── InfoCallout (block flavour) ───────────────────────────────
export function InfoCallout({ icon, children, variant = "blue" }) {
  return (
    <div className={`blk-callout blk-callout--${variant}`}>
      <span className="blk-callout-icon">{icon}</span>
      <span>{children}</span>
    </div>
  );
}
