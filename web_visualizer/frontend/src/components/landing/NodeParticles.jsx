import { useState } from "react";

export default function NodeParticles() {
  const [nodes] = useState(() =>
    Array.from({ length: 12 }).map((_, i) => ({
      id: i,
      top:   `${10 + Math.random() * 80}%`,
      left:  `${5  + Math.random() * 90}%`,
      delay: `${(i * 0.4) % 5}s`,
      size:  Math.random() > 0.6 ? "lg" : "sm",
    }))
  );

  return (
    <div className="particles" aria-hidden="true">
      {nodes.map((n) => (
        <div
          key={n.id}
          className={`particle ${n.size}`}
          style={{ top: n.top, left: n.left, animationDelay: n.delay }}
        />
      ))}
    </div>
  );
}
