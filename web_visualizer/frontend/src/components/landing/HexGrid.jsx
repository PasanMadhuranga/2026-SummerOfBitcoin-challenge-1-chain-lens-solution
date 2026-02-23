export default function HexGrid() {
  return (
    <div className="hex-grid" aria-hidden="true">
      {Array.from({ length: 30 }).map((_, i) => (
        <div
          key={i}
          className="hex"
          style={{ animationDelay: `${(i * 0.3) % 4}s` }}
        />
      ))}
    </div>
  );
}
