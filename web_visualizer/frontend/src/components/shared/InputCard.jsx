export default function InputCard({ topContent, children, bottomContent, error }) {
  return (
    <section className="input-card anim-fade-up">

      {/* ── Card header ── */}
      <div className="card-top">
        <div className="card-corner tl" />
        <div className="card-corner tr" />
        {topContent}
      </div>

      {/* ── Main body ── */}
      {children}

      {/* ── Error bar ── */}
      {error && (
        <div className="error-bar">
          <span className="error-icon">⚠</span>
          {error}
        </div>
      )}

      {/* ── Card footer ── */}
      <div className="card-bottom">
        <div className="card-corner bl" />
        <div className="card-corner br" />
        {bottomContent}
      </div>

    </section>
  );
}
