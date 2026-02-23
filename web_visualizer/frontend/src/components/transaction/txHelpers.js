export function sats(n) { return Number(n).toLocaleString(); }
export function truncate(str, len = 20) {
  if (!str) return "—";
  return str.length <= len ? str : str.slice(0, len) + "…";
}
export function scriptColor(type) {
  const map = {
    p2pkh: "#60a5fa", p2sh: "#a78bfa",
    "p2sh-p2wpkh": "#a78bfa", "p2sh-p2wsh": "#a78bfa",
    p2wpkh: "#34d399", p2wsh: "#34d399",
    p2tr: "#F7931A", p2tr_keypath: "#F7931A", p2tr_scriptpath: "#F7931A",
    op_return: "#9ca3af", unknown: "#9ca3af",
  };
  return map[type?.toLowerCase()] ?? "#9ca3af";
}
export function scriptPlainName(type) {
  const map = {
    p2pkh: "P2PKH", p2sh: "P2SH",
    "p2sh-p2wpkh": "P2SH-P2WPKH", "p2sh-p2wsh": "P2SH-P2WSH",
    p2wpkh: "P2WPKH", p2wsh: "P2WSH",
    p2tr: "P2TR (Taproot)", p2tr_keypath: "P2TR (Taproot)", p2tr_scriptpath: "P2TR (Taproot)",
    op_return: "OP_RETURN", unknown: "Unknown",
  };
  return map[type?.toLowerCase()] ?? type ?? "Unknown";
}
export function warningDesc(code) {
  const map = {
    RBF_SIGNALING: "This transaction can be replaced before it confirms — recipients should wait for a confirmation before treating payment as final.",
    DUST_OUTPUT: "One or more outputs are extremely small (\"dust\"). They may be uneconomical to spend in the future.",
    HIGH_FEE: "The fee rate is unusually high — you may be overpaying miners.",
    UNKNOWN_SCRIPT: "At least one output uses an unrecognised script type.",
  };
  return map[code] ?? code;
}

export const GLOSSARY = {
  input: "An input is a reference to a coin that was previously received. You're \"spending\" it — like handing over a bill to pay for something.",
  output: "An output is a new coin being created and locked to someone's address. The recipient can spend it in a future transaction.",
  fee: "The fee is the difference between what went in and what came out. Miners collect this as payment for including your transaction in a block.",
  vbytes: "Virtual bytes (vBytes) measure the effective size for fee purposes. SegWit transactions get a discount because their witness data counts at ¼ weight.",
  weight: "Weight units (wu) are the raw size metric. 4 wu = 1 vByte. Witness data costs only 1 wu per byte, giving SegWit its fee advantage.",
  segwit: "SegWit (Segregated Witness) moves signature data outside the main transaction body — making transactions smaller and cheaper.",
  op_return: "OP_RETURN outputs store data on-chain. They hold no spendable coins — just arbitrary data embedded permanently.",
  txid: "Transaction ID — a unique fingerprint of this transaction derived by hashing its contents.",
  wtxid: "Witness TXID — like the TXID but also hashes the witness data. Introduced by SegWit to fix transaction malleability.",
  rbf: "Replace-By-Fee — signals this transaction can be bumped by broadcasting a new version with a higher fee before it confirms.",
  timelock: "A timelock delays when a transaction can be mined — until a block height or Unix timestamp is reached.",
  p2pkh: "Pay-to-Public-Key-Hash. Classic Bitcoin (starts with 1). Requires a signature + public key to spend.",
  p2wpkh: "Pay-to-Witness-Public-Key-Hash. Native SegWit (starts with bc1q). Same security as P2PKH, cheaper fees.",
  p2tr: "Pay-to-Taproot. Newest type (starts with bc1p). Most efficient and private — hides complex conditions inside a key.",
  p2sh: "Pay-to-Script-Hash. Allows complex conditions like multisig while keeping the address short (starts with 3).",
  "p2sh-p2wpkh": "P2SH-wrapped SegWit (nested). Looks like a P2SH address (starts with 3) but spends like P2WPKH. Used for older wallet compatibility.",
  "p2sh-p2wsh": "P2SH-wrapped SegWit multisig (nested). Looks like P2SH (starts with 3) but spends like P2WSH. Used for compatibility with older software.",
  witness: "Witness data contains the signatures/keys that prove you can spend an input. In SegWit, stored separately from the main TX body.",
  p2wsh: "Pay-to-Witness-Script-Hash. SegWit version of P2SH — great for multisig with cheaper fees.",
};
