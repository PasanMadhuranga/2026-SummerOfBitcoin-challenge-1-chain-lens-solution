import { useNavigate } from "react-router-dom";
import PageBackground  from "../components/shared/PageBackground";
import HexGrid         from "../components/landing/HexGrid";
import NodeParticles   from "../components/landing/NodeParticles";
import ModeTile        from "../components/landing/ModeTile";
import "./LandingPage.css";

export default function LandingPage() {
  const navigate = useNavigate();

  return (
    <>
      {/* Fixed background layers */}
      <PageBackground />
      <HexGrid />
      <NodeParticles />

      <main className="relative z-10 min-h-screen flex flex-col items-center justify-center px-8 overflow-hidden">
        <div className="flex flex-col items-center gap-2 text-center">

          {/* App name + logo */}
          <div className="flex items-center gap-3 mb-1 animate-fade-down">
            <div className="logo-icon">₿</div>
            <h1 className="app-name">ChainLens</h1>
          </div>

          {/* Tagline */}
          <p className="tagline animate-fade-down-delay">
            See every block. Trace every{" "}
            <span className="text-[#F7931A]">satoshi</span>.
          </p>

          {/* Divider */}
          <div className="divider mt-4 mb-10 animate-fade-in" />

          {/* Mode tiles */}
          <div className="flex flex-wrap gap-6 justify-center animate-fade-up">
            <ModeTile
              icon="⛓"
              label="Transaction Mode"
              sub="trace inputs & outputs"
              onClick={() => navigate("/transaction")}
            />
            <ModeTile
              icon="🧱"
              label="Block Mode"
              sub="explore the blockchain"
              onClick={() => navigate("/block")}
            />
          </div>

        </div>

        {/* Footer */}
        <p className="absolute bottom-8 font-mono text-[0.65rem] tracking-[0.2em] uppercase text-white/20 animate-fade-in-slow">
          Bitcoin Education Platform · ChainLens v1.0
        </p>
      </main>
    </>
  );
}
