import { SectionHeader } from "./TxPrimitives";

export default function StepNetwork({ network }) {
  const nets = [
    { id: "mainnet", icon: "🟠", name: "Mainnet", badge: "LIVE",  color: "#F7931A",
      desc: "The real Bitcoin network. All BTC has real monetary value." },
    { id: "testnet", icon: "🟣", name: "Testnet", badge: "TEST",  color: "#a78bfa",
      desc: "Test network. Coins are valueless — safe for experimentation." },
    { id: "regtest", icon: "🔵", name: "Regtest", badge: "LOCAL", color: "#60a5fa",
      desc: "Private local developer network. Coins generated on demand." },
  ];
  return (
    <section className="tx-section story-step">
      <SectionHeader step="06" icon="🌐" title="Network"
        subtitle="Which Bitcoin network this transaction lives on" />
      <div className="network-grid">
        {nets.map(n => (
          <div key={n.id}
            className={`network-card ${network === n.id ? "network-card--active" : ""}`}
            style={network === n.id ? { borderColor: n.color + "88", boxShadow: `0 0 20px ${n.color}22` } : {}}
          >
            <div className="network-card-top">
              <span className="network-emoji">{n.icon}</span>
              <span className="network-badge"
                style={{ color: n.color, borderColor: n.color + "55", background: n.color + "18" }}>
                {n.badge}
              </span>
            </div>
            <p className="network-name" style={network === n.id ? { color: n.color } : {}}>{n.name}</p>
            <p className="network-desc">{n.desc}</p>
            {network === n.id && (
              <div className="network-active-indicator" style={{ background: n.color }}>
                ✓ This Transaction
              </div>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}
