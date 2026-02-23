export default function PageHeader({
  onBack,
  badgeIcon,
  title,
  subtitle,
  badgeClass = "",
  backLabel = "Home",
}) {
  return (
    <header className="tx-header anim-fade-down">
      <button className="back-btn" onClick={onBack}>
        <span className="back-arrow">←</span> {backLabel}
      </button>
      <div className="tx-title-wrap">
        <div className={`tx-badge ${badgeClass}`}>{badgeIcon}</div>
        <div>
          <h1 className="tx-title">{title}</h1>
          <p className="tx-subtitle">{subtitle}</p>
        </div>
      </div>
    </header>
  );
}
