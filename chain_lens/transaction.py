"""
Bitcoin transaction: parsing, serialization helpers, and per-transaction
analysis primitives (fees, RBF, timelocks, segwit savings, warnings).
"""

from typing import Any, Dict, List, Optional, Tuple

from .primitives import Cursor, encode_varint, hash256, read_varint, rev_hex
from .script import classify_input_spend, classify_spk, disassemble_script

# Dust threshold in satoshis (standard relay policy)
DUST_THRESHOLD_SATS = 546

# Fee warning thresholds
HIGH_FEE_ABS_SATS = 1_000_000
HIGH_FEE_RATE_SAT_VB = 200


# ---------------------------------------------------------------------------
# Transaction parsing
# ---------------------------------------------------------------------------

def parse_tx(raw: bytes) -> Dict[str, Any]:
    """
    Deserialize a raw transaction (hex bytes) into a structured dict.
    Raises ValueError on malformed input.
    """
    cur = Cursor(raw)

    version = cur.u32le()
    segwit, marker_flag_bytes = _detect_segwit(cur)

    vin = _parse_inputs(cur)
    vout = _parse_outputs(cur)

    if segwit:
        _parse_witness(cur, vin)

    locktime = cur.u32le()
    if cur.remaining() != 0:
        raise ValueError("Trailing bytes after transaction")

    stripped = _build_stripped_tx(version, vin, vout, locktime)
    txid = rev_hex(hash256(stripped))
    wtxid = rev_hex(hash256(raw)) if segwit else None

    total_bytes = len(raw)
    stripped_size = len(stripped)

    if segwit:
        # Derive witness_bytes from serialization sizes so the 2-byte
        # marker/flag (0x00 0x01) are automatically included.
        witness_bytes = total_bytes - stripped_size
        weight = stripped_size * 4 + witness_bytes
        vbytes = (weight + 3) // 4
        non_witness_base = stripped_size
    else:
        witness_bytes = 0
        weight = total_bytes * 4
        vbytes = total_bytes
        non_witness_base = total_bytes

    return {
        "version": version,
        "segwit": segwit,
        "txid": txid,
        "wtxid": wtxid,
        "locktime": locktime,
        "vin": vin,
        "vout": vout,
        "size_bytes": total_bytes,
        "weight": weight,
        "vbytes": vbytes,
        "witness_bytes": witness_bytes,
        # Used for segwit savings computation:
        "non_witness_bytes_savings": non_witness_base,
        "total_bytes": total_bytes,
        # Raw bytes kept for re-use by callers:
        "raw": raw,
        "stripped": stripped,
        "marker_flag_bytes": marker_flag_bytes,
    }


def _detect_segwit(cur: Cursor) -> Tuple[bool, bytes]:
    if cur.remaining() >= 2 and cur.data[cur.i] == 0x00 and cur.data[cur.i + 1] >= 0x01:
        return True, cur.take(2)
    return False, b""


def _parse_inputs(cur: Cursor) -> List[Dict[str, Any]]:
    count, _ = read_varint(cur)
    inputs = []
    for _ in range(count):
        prev_txid_le = cur.take(32)
        prev_vout = cur.u32le()
        script_len, _ = read_varint(cur)
        script_sig = cur.take(script_len)
        sequence = cur.u32le()
        inputs.append({
            "prev_txid_le": prev_txid_le,
            "txid": rev_hex(prev_txid_le),
            "vout": prev_vout,
            "script_sig": script_sig,
            "sequence": sequence,
            "witness": [],
        })
    return inputs


def _parse_outputs(cur: Cursor) -> List[Dict[str, Any]]:
    count, _ = read_varint(cur)
    outputs = []
    for n in range(count):
        value = cur.u64le()
        spk_len, _ = read_varint(cur)
        spk = cur.take(spk_len)
        outputs.append({"n": n, "value_sats": value, "script_pubkey": spk})
    return outputs


def _parse_witness(cur: Cursor, vin: List[Dict[str, Any]]) -> None:
    """Populate witness fields on each input in-place."""
    for inp in vin:
        item_count, _ = read_varint(cur)
        items = []
        for _ in range(item_count):
            ln, _ = read_varint(cur)
            items.append(cur.take(ln).hex())
        inp["witness"] = items


def _build_stripped_tx(
    version: int,
    vin: List[Dict[str, Any]],
    vout: List[Dict[str, Any]],
    locktime: int,
) -> bytes:
    """Serialize a transaction without witness data (for txid computation)."""
    buf = bytearray()
    buf += version.to_bytes(4, "little")
    buf += encode_varint(len(vin))
    for inp in vin:
        buf += inp["prev_txid_le"]
        buf += inp["vout"].to_bytes(4, "little")
        buf += encode_varint(len(inp["script_sig"]))
        buf += inp["script_sig"]
        buf += inp["sequence"].to_bytes(4, "little")
    buf += encode_varint(len(vout))
    for outp in vout:
        buf += outp["value_sats"].to_bytes(8, "little")
        buf += encode_varint(len(outp["script_pubkey"]))
        buf += outp["script_pubkey"]
    buf += locktime.to_bytes(4, "little")
    return bytes(buf)


# ---------------------------------------------------------------------------
# Transaction analysis helpers
# ---------------------------------------------------------------------------

def is_rbf(vin: List[Dict[str, Any]]) -> bool:
    """BIP-125: transaction signals RBF if any input has sequence < 0xFFFFFFFE."""
    return any(inp["sequence"] < 0xFFFFFFFE for inp in vin)


def locktime_type_value(locktime: int) -> Tuple[str, int]:
    if locktime == 0:
        return "none", 0
    if locktime < 500_000_000:
        return "block_height", locktime
    return "unix_timestamp", locktime


def relative_timelock(sequence: int) -> Dict[str, Any]:
    """BIP-68 relative timelock decoding."""
    DISABLE_FLAG = 1 << 31
    TYPE_FLAG = 1 << 22
    VALUE_MASK = 0xFFFF

    if sequence & DISABLE_FLAG:
        return {"enabled": False}
    value = sequence & VALUE_MASK
    if sequence & TYPE_FLAG:
        return {"enabled": True, "type": "time", "value": value * 512}
    return {"enabled": True, "type": "blocks", "value": value}


def compute_segwit_savings(
    segwit: bool,
    witness_bytes: int,
    non_witness_base: int,
    total_bytes: int,
) -> Optional[Dict[str, Any]]:
    if not segwit:
        return None
    weight_actual = non_witness_base * 4 + witness_bytes
    weight_if_legacy = total_bytes * 4
    savings_pct = (
        (weight_if_legacy - weight_actual) / weight_if_legacy * 100.0
        if weight_if_legacy > 0
        else 0.0
    )
    return {
        "witness_bytes": witness_bytes,
        "non_witness_bytes": non_witness_base,
        "total_bytes": total_bytes,
        "weight_actual": weight_actual,
        "weight_if_legacy": weight_if_legacy,
        "savings_pct": round(savings_pct, 2),
    }


# ---------------------------------------------------------------------------
# Building transaction reports (shared by tx-mode and block-mode)
# ---------------------------------------------------------------------------

def build_tx_report(
    tx: Dict[str, Any],
    prevouts: Optional[List[Dict[str, Any]]],
    is_coinbase: bool,
) -> Dict[str, Any]:
    """
    Produce a full transaction analysis report.

    `prevouts` must be aligned with `tx["vin"]` for non-coinbase transactions.
    Pass None for coinbase.
    """
    vin_report, total_in = _build_vin_report(tx, prevouts, is_coinbase)
    vout_report, total_out, has_unknown_output, has_dust = _build_vout_report(tx)

    fee = 0 if is_coinbase else _compute_fee(total_in, total_out)
    fee_rate = (fee / tx["vbytes"]) if (not is_coinbase and tx["vbytes"] > 0) else 0.0

    rbf = is_rbf(tx["vin"]) if not is_coinbase else False
    lt_type, lt_val = locktime_type_value(tx["locktime"])
    segwit_savings = compute_segwit_savings(
        tx["segwit"], tx["witness_bytes"], tx["non_witness_bytes_savings"], tx["total_bytes"]
    )

    warnings = _build_warnings(
        is_coinbase=is_coinbase,
        fee=fee,
        fee_rate=fee_rate,
        has_dust=has_dust,
        has_unknown_output=has_unknown_output,
        rbf=rbf,
    )

    return {
        "ok": True,
        "network": "mainnet",
        "segwit": tx["segwit"],
        "txid": tx["txid"],
        "wtxid": tx["wtxid"] if tx["segwit"] else None,
        "version": tx["version"],
        "locktime": tx["locktime"],
        "size_bytes": tx["size_bytes"],
        "weight": tx["weight"],
        "vbytes": tx["vbytes"],
        "total_input_sats": int(total_in),
        "total_output_sats": int(total_out),
        "fee_sats": int(fee),
        "fee_rate_sat_vb": round(float(fee_rate), 2),
        "rbf_signaling": bool(rbf),
        "locktime_type": lt_type,
        "locktime_value": lt_val,
        "segwit_savings": segwit_savings,
        "vin": vin_report,
        "vout": vout_report,
        "warnings": warnings,
    }


def _build_vin_report(
    tx: Dict[str, Any],
    prevouts: Optional[List[Dict[str, Any]]],
    is_coinbase: bool,
) -> Tuple[List[Dict[str, Any]], int]:
    vin_report = []
    total_in = 0

    for idx, inp in enumerate(tx["vin"]):
        prev = _get_prevout(prevouts, idx, is_coinbase)
        if prev is not None:
            total_in += int(prev["value_sats"])

        in_type, in_addr, wscript_asm = (
            ("coinbase", None, None)
            if is_coinbase
            else classify_input_spend(prev["script_pubkey"], inp["script_sig"], inp["witness"])
        )

        entry: Dict[str, Any] = {
            "txid": inp["txid"],
            "vout": inp["vout"],
            "sequence": inp["sequence"],
            "script_sig_hex": inp["script_sig"].hex(),
            "script_asm": disassemble_script(inp["script_sig"]),
            "witness": inp["witness"] if tx["segwit"] else [],
            "script_type": in_type,
            "address": in_addr,
            "relative_timelock": relative_timelock(inp["sequence"]),
        }

        if prev is not None:
            entry["prevout"] = {
                "value_sats": int(prev["value_sats"]),
                "script_pubkey_hex": prev["script_pubkey_hex"],
            }

        if wscript_asm is not None and in_type in ("p2wsh", "p2sh-p2wsh"):
            entry["witness_script_asm"] = wscript_asm

        vin_report.append(entry)

    return vin_report, total_in


def _get_prevout(
    prevouts: Optional[List[Dict[str, Any]]],
    idx: int,
    is_coinbase: bool,
) -> Optional[Dict[str, Any]]:
    if is_coinbase:
        return None
    if prevouts is None or idx >= len(prevouts):
        raise ValueError(f"Missing undo prevout for non-coinbase input at index {idx}")
    return prevouts[idx]


def _build_vout_report(
    tx: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], int, bool, bool]:
    vout_report = []
    total_out = 0
    has_unknown_output = False
    has_dust = False

    for outp in tx["vout"]:
        spk = outp["script_pubkey"]
        stype, addr, extra = classify_spk(spk)
        value = int(outp["value_sats"])
        total_out += value

        if stype == "unknown":
            has_unknown_output = True
        if stype != "op_return" and value < DUST_THRESHOLD_SATS:
            has_dust = True

        entry: Dict[str, Any] = {
            "n": outp["n"],
            "value_sats": value,
            "script_pubkey_hex": spk.hex(),
            "script_asm": disassemble_script(spk),
            "script_type": stype,
            "address": addr,
        }
        entry.update(extra)
        vout_report.append(entry)

    return vout_report, total_out, has_unknown_output, has_dust


def _compute_fee(total_in: int, total_out: int) -> int:
    fee = total_in - total_out
    if fee < 0:
        raise ValueError("Invalid accounting: total_output_sats exceeds total_input_sats")
    return fee


def _build_warnings(
    is_coinbase: bool,
    fee: int,
    fee_rate: float,
    has_dust: bool,
    has_unknown_output: bool,
    rbf: bool,
) -> List[Dict[str, Any]]:
    warnings = []
    if not is_coinbase and (fee > HIGH_FEE_ABS_SATS or fee_rate > HIGH_FEE_RATE_SAT_VB):
        warnings.append({"code": "HIGH_FEE"})
    if has_dust:
        warnings.append({"code": "DUST_OUTPUT"})
    if has_unknown_output:
        warnings.append({"code": "UNKNOWN_OUTPUT_SCRIPT"})
    if rbf:
        warnings.append({"code": "RBF_SIGNALING"})
    return warnings
