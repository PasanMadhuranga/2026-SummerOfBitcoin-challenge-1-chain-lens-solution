export default function InfoStrip({ items }) {
  return (
    <div className="info-strip anim-fade-in-slow">
      {items.map(({ icon, label }, i) => (
        <>
          <div key={label} className="info-item">
            <span className="info-icon">{icon}</span>
            <span>{label}</span>
          </div>
          {i < items.length - 1 && (
            <div key={`divider-${i}`} className="info-divider" />
          )}
        </>
      ))}
    </div>
  );
}
