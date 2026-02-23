export default function LoadingOverlay() {
  return (
    <div className="loading-overlay">
      <div className="loading-inner">
        {/* Hex spinner */}
        <div className="hex-spinner-wrap">
          <div className="hex-spinner">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="hex-ring" style={{ animationDelay: `${i * 0.15}s` }} />
            ))}
          </div>
          <span className="hex-btc">₿</span>
        </div>

        {/* Scanning bar */}
        <div className="scan-bar-track">
          <div className="scan-bar" />
        </div>

        {/* Status messages cycling */}
        <p className="loading-label">Decoding transaction</p>
        <p className="loading-sub">Parsing inputs &amp; outputs...</p>
      </div>
    </div>
  );
}

