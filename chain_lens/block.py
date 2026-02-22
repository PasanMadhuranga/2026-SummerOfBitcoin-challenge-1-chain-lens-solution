"""
Bitcoin block: header parsing, transaction streaming from block payloads,
undo record (rev*.dat) parsing, Merkle root verification, and full block
analysis that joins block data with undo data to produce per-tx reports.
"""

import json
import os
from typing import Any, Dict, List, Optional, Set, Tuple

from .primitives import (
    Cursor,
    hash256,
    read_varint,
    read_core_varint,
    rev_hex,
    read_file_bytes,
    ensure_dir,
    error,
)
from .script import classify_spk
from .transaction import build_tx_report, parse_tx


# ---------------------------------------------------------------------------
# XOR decoding (Bitcoin Core ≥27 obfuscation)
# ---------------------------------------------------------------------------

def xor_decode(data: bytes, key: bytes) -> bytes:
    """XOR-decode `data` with a repeating `key`. No-op if key is empty/all-zero."""
    if not key or all(b == 0 for b in key):
        return data
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def load_xor_key(xor_path: str) -> bytes:
    return read_file_bytes(xor_path)


# ---------------------------------------------------------------------------
# Bitcoin Core record framing: [magic(4)] [size(4 LE)] [payload(size)]
# ---------------------------------------------------------------------------

def parse_core_records(data: bytes) -> List[bytes]:
    """
    Parse sequential [magic][size][payload] records.
    Stops gracefully on incomplete trailing records.
    """
    cur = Cursor(data)
    records: List[bytes] = []
    while cur.remaining() >= 8:
        cur.take(4)          # magic (not validated here)
        size = cur.u32le()
        if cur.remaining() < size:
            break
        records.append(cur.take(size))
    return records


def parse_core_records_resync(data: bytes, magic: bytes) -> List[bytes]:
    """
    Like `parse_core_records` but re-syncs on `magic` if the stream is
    misaligned (as can happen in rev*.dat files).
    """
    n = len(data)
    i = 0
    records: List[bytes] = []

    while i + 8 <= n:
        if data[i : i + 4] != magic:
            j = data.find(magic, i + 1)
            if j == -1 or j + 8 > n:
                break
            i = j

        size = int.from_bytes(data[i + 4 : i + 8], "little")
        start = i + 8
        end = start + size
        if end > n:
            break

        records.append(data[start:end])
        i = end

    return records


# ---------------------------------------------------------------------------
# Merkle root
# ---------------------------------------------------------------------------

def merkle_root_from_txids(txid_les: List[bytes]) -> bytes:
    """Compute the Merkle root from a list of little-endian txids."""
    if not txid_les:
        return b"\x00" * 32
    layer = list(txid_les)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [hash256(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


# ---------------------------------------------------------------------------
# Block header
# ---------------------------------------------------------------------------

def parse_block_header(cur: Cursor) -> Dict[str, Any]:
    start = cur.i
    version = cur.u32le()
    prev_block_le = cur.take(32)
    merkle_root_le = cur.take(32)
    timestamp = cur.u32le()
    bits = cur.take(4)
    nonce = cur.u32le()

    header_bytes = cur.data[start : cur.i]
    if len(header_bytes) != 80:
        raise ValueError("Block header must be 80 bytes")

    block_hash = rev_hex(hash256(header_bytes))
    return {
        "version": version,
        "prev_block_hash": rev_hex(prev_block_le),
        "merkle_root": rev_hex(merkle_root_le),
        "merkle_root_le": merkle_root_le,
        "timestamp": timestamp,
        "bits": bits.hex(),
        "nonce": nonce,
        "block_hash": block_hash,
        "header_bytes": header_bytes,
    }


# ---------------------------------------------------------------------------
# Transaction streaming from a block payload
# ---------------------------------------------------------------------------

def stream_tx_from_block(cur: Cursor) -> Dict[str, Any]:
    """
    Slice one raw transaction out of a block byte stream, then parse it.
    This avoids materializing each tx independently before we know its bounds.
    """
    start = cur.i
    cur.u32le()  # version

    segwit = (
        cur.remaining() >= 2
        and cur.data[cur.i] == 0x00
        and cur.data[cur.i + 1] == 0x01
    )
    if segwit:
        cur.take(2)

    vin_count, _ = read_varint(cur)
    for _ in range(vin_count):
        cur.take(32)                        # prev txid
        cur.take(4)                         # vout index
        script_len, _ = read_varint(cur)
        cur.take(script_len)                # scriptSig
        cur.take(4)                         # sequence

    vout_count, _ = read_varint(cur)
    for _ in range(vout_count):
        cur.take(8)                         # value
        spk_len, _ = read_varint(cur)
        cur.take(spk_len)                   # scriptPubKey

    if segwit:
        for _ in range(vin_count):
            item_count, _ = read_varint(cur)
            for _ in range(item_count):
                ln, _ = read_varint(cur)
                cur.take(ln)

    cur.take(4)  # locktime

    return parse_tx(cur.data[start : cur.i])


# ---------------------------------------------------------------------------
# Undo data (rev*.dat): Bitcoin Core compression
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def _mod_sqrt_secp256k1(a: int) -> Optional[int]:
    """Compute modular square root on secp256k1's field, or None if not a QR."""
    if a == 0:
        return 0
    y = pow(a, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    return y if (y * y) % _SECP256K1_P == a % _SECP256K1_P else None


def decompress_amount(x: int) -> int:
    """Bitcoin Core DecompressAmount: recover satoshi value from compact encoding."""
    if x == 0:
        return 0
    x -= 1
    exponent = x % 10
    x //= 10
    if exponent < 9:
        digit = (x % 9) + 1
        x //= 9
        mantissa = x * 10 + digit
    else:
        mantissa = x + 1
    return mantissa * (10 ** exponent)


def decompress_script(cur: Cursor) -> bytes:
    """
    Bitcoin Core CScriptCompressor decoder.

    Encoding key (n_size from CVarInt):
      0 → P2PKH  (20-byte hash follows)
      1 → P2SH   (20-byte hash follows)
      2, 3 → P2PK compressed (32-byte x-coord follows; prefix is n_size itself)
      4, 5 → P2PK uncompressed (32-byte x-coord; y recovered from curve)
      ≥6  → raw script of length (n_size − 6)
    """
    n_size = read_core_varint(cur)

    if n_size == 0:
        h160 = cur.take(20)
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"

    if n_size == 1:
        h160 = cur.take(20)
        return b"\xa9\x14" + h160 + b"\x87"

    if n_size in (2, 3):
        x = cur.take(32)
        return bytes([0x21, n_size]) + x + b"\xac"

    if n_size in (4, 5):
        x_bytes = cur.take(32)
        x = int.from_bytes(x_bytes, "big")
        y2 = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
        y = _mod_sqrt_secp256k1(y2)
        if y is None:
            pubkey = b"\x04" + x_bytes + b"\x00" * 32
        else:
            want_odd = (n_size == 5)
            if bool(y & 1) != want_odd:
                y = _SECP256K1_P - y
            pubkey = b"\x04" + x_bytes + y.to_bytes(32, "big")
        return bytes([0x41]) + pubkey + b"\xac"

    raw_len = n_size - 6
    if raw_len > cur.remaining():
        raise ValueError(
            f"CScriptCompressor raw_len too large: n_size={n_size}, "
            f"raw_len={raw_len}, remaining={cur.remaining()}"
        )
    return cur.take(raw_len)


def _parse_coin_from_undo(cur: Cursor) -> Dict[str, Any]:
    read_core_varint(cur)   # code (height + coinbase flag, not needed here)
    read_core_varint(cur)   # second code field (ignored)
    comp_value = read_core_varint(cur)
    value_sats = decompress_amount(comp_value)
    spk = decompress_script(cur)
    return {
        "value_sats": int(value_sats),
        "script_pubkey": spk,
        "script_pubkey_hex": spk.hex(),
    }


def parse_block_undo(
    undo_payload: bytes,
    txs: List[Dict[str, Any]],
) -> List[List[Dict[str, Any]]]:
    """
    Parse undo data for a block, returning prevouts for each non-coinbase tx.

    Returns a list aligned with txs[1:]: result[i] is the list of prevouts
    for txs[i+1], in input order.
    Raises ValueError on count mismatches or parse errors.
    """
    if not txs:
        return []

    cur = Cursor(undo_payload)
    expected_tx_undos = len(txs) - 1

    txundo_cnt, _ = read_varint(cur)
    if txundo_cnt != expected_tx_undos:
        raise ValueError(
            f"Undo txundo count mismatch: got {txundo_cnt}, expected {expected_tx_undos}"
        )

    all_prevouts: List[List[Dict[str, Any]]] = []
    for tx_index in range(1, len(txs)):
        expected_vin_len = len(txs[tx_index]["vin"])
        inundo_cnt, _ = read_varint(cur)
        if inundo_cnt != expected_vin_len:
            raise ValueError(
                f"Undo input count mismatch for tx {tx_index}: "
                f"got {inundo_cnt}, expected {expected_vin_len}"
            )

        prevouts: List[Dict[str, Any]] = []
        for input_idx in range(inundo_cnt):
            try:
                prevouts.append(_parse_coin_from_undo(cur))
            except Exception as e:
                context = cur.data[cur.i : cur.i + 40].hex()
                raise ValueError(
                    f"Undo coin parse failed at tx_index={tx_index}, "
                    f"input_index={input_idx}, offset={cur.i}, "
                    f"remaining={cur.remaining()}, next_40_bytes={context}: {e}"
                ) from e
        all_prevouts.append(prevouts)

    if cur.remaining() != 0:
        raise ValueError("Trailing bytes after undo payload")

    return all_prevouts


# ---------------------------------------------------------------------------
# Coinbase BIP-34 height extraction
# ---------------------------------------------------------------------------

def decode_bip34_height(coinbase_script_sig: bytes) -> Optional[int]:
    """Extract the block height pushed at the start of a BIP-34 coinbase scriptSig."""
    if not coinbase_script_sig:
        return None

    script = coinbase_script_sig
    op = script[0]

    def read_le_int(offset: int, size: int) -> Optional[int]:
        end = offset + size
        if end > len(script):
            return None
        return int.from_bytes(script[offset:end], "little")

    if 0x01 <= op <= 0x4B:
        return read_le_int(1, op)

    if op == 0x4C and len(script) >= 2:
        ln = script[1]
        return read_le_int(2, ln)

    if op == 0x4D and len(script) >= 3:
        ln = int.from_bytes(script[1:3], "little")
        return read_le_int(3, ln)

    if op == 0x4E and len(script) >= 5:
        ln = int.from_bytes(script[1:5], "little")
        return read_le_int(5, ln)

    return None


# ---------------------------------------------------------------------------
# Block body parsing (for matching and for analysis)
# ---------------------------------------------------------------------------

def parse_block_transactions(
    block_payload: bytes,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    Parse a block payload: header + all transactions.
    Verifies the Merkle root.
    Returns (header_dict, list_of_parsed_txs).
    Raises ValueError on any inconsistency.
    """
    cur = Cursor(block_payload)
    header = parse_block_header(cur)

    tx_count, _ = read_varint(cur)
    txs: List[Dict[str, Any]] = []
    txid_les: List[bytes] = []

    for _ in range(tx_count):
        tx = stream_tx_from_block(cur)
        txs.append(tx)
        txid_les.append(bytes.fromhex(tx["txid"])[::-1])

    if cur.remaining() != 0:
        raise ValueError("Trailing bytes after block transactions")

    computed_merkle = merkle_root_from_txids(txid_les)
    if computed_merkle != header["merkle_root_le"]:
        raise ValueError(
            f"Merkle mismatch: computed {rev_hex(computed_merkle)}, "
            f"header has {header['merkle_root']}"
        )

    if not txs:
        raise ValueError("Block has zero transactions")

    return header, txs


# ---------------------------------------------------------------------------
# Undo matching: pair each block to its undo record
# ---------------------------------------------------------------------------

def _quick_txundo_count(undo_payload: bytes) -> int:
    """Read only the outer CompactSize (txundo count) from an undo payload."""
    value, _ = read_varint(Cursor(undo_payload))
    return int(value)


def find_matching_undo_index(
    txs: List[Dict[str, Any]],
    rev_payloads: List[bytes],
    unused_indices: Set[int],
) -> int:
    """
    Find the undo record in `rev_payloads` that matches `txs`.

    First filters candidates by outer txundo count, then validates with a
    full parse. Falls back to trying all unused indices if the count filter
    misses due to corruption.

    Returns the index into `rev_payloads`, or raises ValueError if none match.
    """
    expected = max(0, len(txs) - 1)

    candidates = [
        j for j in unused_indices
        if _safe_txundo_count(rev_payloads[j]) == expected
    ]

    for j in candidates:
        try:
            parse_block_undo(rev_payloads[j], txs)
            return j
        except Exception:
            pass

    # Fallback: brute-force all unused (handles edge-case corruption)
    for j in unused_indices:
        try:
            parse_block_undo(rev_payloads[j], txs)
            return j
        except Exception:
            pass

    raise ValueError("No matching undo record found for this block")


def _safe_txundo_count(payload: bytes) -> int:
    try:
        return _quick_txundo_count(payload)
    except Exception:
        return -1


# ---------------------------------------------------------------------------
# Single-block analysis
# ---------------------------------------------------------------------------

def analyze_one_block(block_payload: bytes, undo_payload: bytes) -> Dict[str, Any]:
    """
    Fully analyze one block (payload + undo data).
    Returns a structured JSON-serializable report or an error dict.
    """
    cur = Cursor(block_payload)
    header = parse_block_header(cur)

    tx_count, _ = read_varint(cur)
    txs: List[Dict[str, Any]] = []
    txid_les: List[bytes] = []

    for _ in range(tx_count):
        tx = stream_tx_from_block(cur)
        txs.append(tx)
        txid_les.append(bytes.fromhex(tx["txid"])[::-1])

    if cur.remaining() != 0:
        raise ValueError("Trailing bytes after block transactions")

    computed_merkle = merkle_root_from_txids(txid_les)
    if computed_merkle != header["merkle_root_le"]:
        return error(
            "MERKLE_MISMATCH",
            f"Computed {rev_hex(computed_merkle)} does not match header {header['merkle_root']}",
        )

    if not txs:
        raise ValueError("Block has zero transactions")

    prevouts_by_tx = parse_block_undo(undo_payload, txs)

    coinbase_tx = txs[0]
    _validate_coinbase(coinbase_tx)
    cb_script = coinbase_tx["vin"][0]["script_sig"]

    tx_reports, total_fees, total_weight, total_vbytes_noncb, script_type_summary = (
        _build_block_tx_reports(txs, prevouts_by_tx)
    )

    avg_fee_rate = total_fees / total_vbytes_noncb if total_vbytes_noncb > 0 else 0.0

    return {
        "ok": True,
        "mode": "block",
        "block_header": {
            "version": header["version"],
            "prev_block_hash": header["prev_block_hash"],
            "merkle_root": header["merkle_root"],
            "merkle_root_valid": True,
            "timestamp": header["timestamp"],
            "bits": header["bits"],
            "nonce": header["nonce"],
            "block_hash": header["block_hash"],
        },
        "tx_count": int(tx_count),
        "coinbase": {
            "bip34_height": decode_bip34_height(cb_script),
            "coinbase_script_hex": cb_script.hex(),
            "total_output_sats": int(sum(o["value_sats"] for o in coinbase_tx["vout"])),
        },
        "transactions": tx_reports,
        "block_stats": {
            "total_fees_sats": int(total_fees),
            "total_weight": int(total_weight),
            "avg_fee_rate_sat_vb": round(float(avg_fee_rate), 2),
            "script_type_summary": script_type_summary,
        },
    }


def _validate_coinbase(coinbase_tx: Dict[str, Any]) -> None:
    if len(coinbase_tx["vin"]) != 1:
        raise ValueError("Coinbase must have exactly one input")
    cb_in = coinbase_tx["vin"][0]
    if cb_in["txid"] != "00" * 32 or int(cb_in["vout"]) != 0xFFFFFFFF:
        raise ValueError("First transaction is not a valid coinbase (bad outpoint)")


def _build_block_tx_reports(
    txs: List[Dict[str, Any]],
    prevouts_by_tx: List[List[Dict[str, Any]]],
) -> Tuple[List[Dict[str, Any]], int, int, int, Dict[str, int]]:
    """
    Build per-transaction reports and aggregate block-level statistics.
    Returns (tx_reports, total_fees, total_weight, total_vbytes_noncb, script_type_summary).
    """
    tx_reports: List[Dict[str, Any]] = []
    total_fees = 0
    total_weight = 0
    total_vbytes_noncb = 0
    script_type_summary: Dict[str, int] = {}

    for i, tx in enumerate(txs):
        is_coinbase = (i == 0)
        prevouts = None if is_coinbase else prevouts_by_tx[i - 1]

        report = build_tx_report(tx, prevouts, is_coinbase=is_coinbase)
        tx_reports.append(report)

        total_weight += int(tx["weight"])

        for outp in report["vout"]:
            stype = outp.get("script_type") or "unknown"
            script_type_summary[stype] = script_type_summary.get(stype, 0) + 1

        if not is_coinbase:
            total_fees += int(report["fee_sats"])
            total_vbytes_noncb += int(report["vbytes"])

    return tx_reports, total_fees, total_weight, total_vbytes_noncb, script_type_summary


# ---------------------------------------------------------------------------
# Entry point: process blk*.dat + rev*.dat file pair
# ---------------------------------------------------------------------------

def analyze_block_files(
    blk_path: str,
    rev_path: str,
    xor_path: str,
    out_dir: str = "out",
) -> Dict[str, Any]:
    """
    Parse a blk*.dat / rev*.dat file pair, match each block to its undo
    record, and write one JSON report per block into `out_dir`.

    Returns {"ok": True} on success, or an error dict on failure.
    """
    ensure_dir(out_dir)

    xor_key = load_xor_key(xor_path)
    blk_raw = read_file_bytes(blk_path)
    rev_raw = read_file_bytes(rev_path)

    if len(blk_raw) < 4:
        return error("INVALID_BLOCK_FILES", "blk file too small")

    magic = blk_raw[:4]
    blk_payloads = [xor_decode(r, xor_key) for r in parse_core_records(blk_raw)]
    rev_payloads = [xor_decode(r, xor_key) for r in parse_core_records_resync(rev_raw, magic)]

    if not blk_payloads or not rev_payloads:
        return error("MISSING_RECORDS", "No block/undo records found")

    unused_rev = set(range(len(rev_payloads)))

    for blk_index, block_payload in enumerate(blk_payloads):
        result = _process_single_block(
            blk_index, block_payload, rev_payloads, unused_rev, out_dir
        )
        if result is not None:
            return result

        # Current behaviour: only process the first block
        break

    return {"ok": True}


def _process_single_block(
    blk_index: int,
    block_payload: bytes,
    rev_payloads: List[bytes],
    unused_rev: Set[int],
    out_dir: str,
) -> Optional[Dict[str, Any]]:
    """
    Parse, match undo, analyse, and write one block.
    Returns an error dict on failure, or None on success.
    """
    try:
        _header, txs = parse_block_transactions(block_payload)
    except Exception as e:
        return error("INVALID_BLOCK", f"Block parse failed at blk_index={blk_index}: {e}")

    try:
        rev_index = find_matching_undo_index(txs, rev_payloads, unused_rev)
    except Exception as e:
        return error("INVALID_BLOCK", f"Undo match failed for blk_index={blk_index}: {e}")

    unused_rev.discard(rev_index)

    try:
        report = analyze_one_block(block_payload, rev_payloads[rev_index])
    except Exception as e:
        return error(
            "INVALID_BLOCK",
            f"Block analysis failed at blk_index={blk_index}, rev_index={rev_index}: {e}",
        )

    if not report.get("ok"):
        return report

    block_hash = report["block_header"]["block_hash"]
    out_path = os.path.join(out_dir, f"{block_hash}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False)

    return None
