// ── Block-specific helpers ────────────────────────────────────
export function num(n) {
  return Number(n).toLocaleString();
}

export function tsToDate(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toUTCString();
}

export function scriptColor(type) {
  const map = {
    p2pkh: "#60a5fa",
    p2sh: "#a78bfa",
    p2wpkh: "#34d399",
    p2wsh: "#34d399",
    p2tr: "#F7931A",
    op_return: "#9ca3af",
    unknown: "#9ca3af",
  };
  return map[type?.toLowerCase()] ?? "#9ca3af";
}

export function scriptPlainName(type) {
  const map = {
    p2pkh: "P2PKH",
    p2sh: "P2SH",
    p2wpkh: "P2WPKH",
    p2wsh: "P2WSH",
    p2tr: "P2TR",
    op_return: "OP_RETURN",
    unknown: "Unknown",
  };
  return map[type?.toLowerCase()] ?? type ?? "Unknown";
}
