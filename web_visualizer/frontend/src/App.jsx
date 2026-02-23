import { BrowserRouter, Routes, Route } from "react-router-dom";
import LandingPage from "./pages/LandingPage";
import TransactionPage from "./pages/TransactionPage";
import BlockPage from "./pages/BlockPage";
import AnalyzeTransactionPage from "./pages/AnalyzeTransactionPage";
import AnalyzeBlockPage from "./pages/AnalyzeBlockPage";

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/transaction" element={<TransactionPage />} />
        <Route path="/transaction/analysis" element={<AnalyzeTransactionPage />} />
        <Route path="/block" element={<BlockPage />} />
        <Route path="/block/analysis" element={<AnalyzeBlockPage />} />
      </Routes>
    </BrowserRouter>
  );
}