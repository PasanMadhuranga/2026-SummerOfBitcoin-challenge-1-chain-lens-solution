# chain_lens/analyze_block.py
import os
import sys
import json
from typing import Any, Dict, List, Optional, Tuple

# Reuse existing tx-mode code (must exist in chain_lens/analyze_tx.py)
from .analyze_tx import (  # type: ignore
    error,
    hash256,
    rev_hex,
    Cursor,
    read_varint,  # Bitcoin CompactSize
    disassemble_script,
    classify_spk,
    classify_input_spend,
    relative_timelock,
    is_rbf,
    locktime_type_value,
    compute_segwit_savings,
    parse_tx,
)

###############################################################################
# Bitcoin Core varint (CVarInt) for undo compression fields
###############################################################################


def read_core_varint(cur: Cursor) -> int:
    """
    Bitcoin Core VARINT (CVarInt): base-128 with continuation.
    This is NOT the same as Bitcoin CompactSize.
    """
    n = 0
    while True:
        ch = cur.u8()
        n = (n << 7) | (ch & 0x7F)
        if ch & 0x80:
            n += 1
        else:
            return n


###############################################################################
# File + XOR helpers
###############################################################################


def ensure_out_dir() -> None:
    os.makedirs("out", exist_ok=True)


def read_file_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def load_xor_key(xor_path: str) -> bytes:
    return read_file_bytes(xor_path)


def xor_decode(data: bytes, key: bytes) -> bytes:
    # XOR key repeats. If key is empty or all zeros, no-op.
    if not key or all(b == 0 for b in key):
        return data
    out = bytearray(len(data))
    klen = len(key)
    for i, b in enumerate(data):
        out[i] = b ^ key[i % klen]
    return bytes(out)


###############################################################################
# Bitcoin Core record framing: [magic(4)][size(4 LE)][payload(size)]
###############################################################################


def parse_core_records(file_bytes: bytes) -> List[bytes]:
    """
    Parse [magic][size][payload] records.
    Tolerant of partial trailing bytes:
      - if framing incomplete at end: stop
      - if payload incomplete at end: stop
    """
    cur = Cursor(file_bytes)
    records: List[bytes] = []
    while cur.remaining() > 0:
        if cur.remaining() < 8:
            break
        _magic = cur.take(4)
        sz = cur.u32le()
        if cur.remaining() < sz:
            break
        records.append(cur.take(sz))
    return records


def parse_core_records_resync(file_bytes: bytes, magic: bytes) -> List[bytes]:
    """
    Parse [magic][size][payload] records, but if stream is not aligned
    (e.g., padding bytes between records), scan forward until next 'magic'.

    This is safer than assuming a fixed gap length.
    """
    data = file_bytes
    n = len(data)
    i = 0
    records: List[bytes] = []

    while True:
        if i + 8 > n:
            break

        if data[i:i + 4] != magic:
            j = data.find(magic, i + 1)
            if j == -1:
                break
            i = j
            if i + 8 > n:
                break

        sz = int.from_bytes(data[i + 4:i + 8], "little")
        start = i + 8
        end = start + sz
        if end > n:
            break

        records.append(data[start:end])
        i = end

    return records


###############################################################################
# Merkle root
###############################################################################


def merkle_root_from_txids(txid_les: List[bytes]) -> bytes:
    if not txid_les:
        return b"\x00" * 32
    layer = list(txid_les)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        nxt: List[bytes] = []
        for i in range(0, len(layer), 2):
            nxt.append(hash256(layer[i] + layer[i + 1]))
        layer = nxt
    return layer[0]


###############################################################################
# Block header parsing
###############################################################################


def parse_block_header(cur: Cursor) -> Dict[str, Any]:
    header_start = cur.i

    version = cur.u32le()
    prev_block_le = cur.take(32)
    merkle_root_le = cur.take(32)
    timestamp = cur.u32le()
    bits = cur.take(4)
    nonce = cur.u32le()

    header_bytes = cur.data[header_start:cur.i]
    if len(header_bytes) != 80:
        raise ValueError("Block header must be 80 bytes")

    block_hash_le = hash256(header_bytes)
    block_hash = rev_hex(block_hash_le)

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


###############################################################################
# Streaming tx slicing from block payload (then reuse parse_tx(raw_bytes))
###############################################################################


def parse_tx_from_block_stream(block_cur: Cursor) -> Dict[str, Any]:
    start = block_cur.i

    _version = block_cur.u32le()

    segwit = False
    if block_cur.remaining() >= 2:
        if block_cur.data[block_cur.i] == 0x00 and block_cur.data[block_cur.i + 1] == 0x01:
            segwit = True
            block_cur.take(2)

    vin_cnt, _ = read_varint(block_cur)
    for _ in range(vin_cnt):
        block_cur.take(32)  # prev txid
        block_cur.take(4)   # vout
        slen, _ = read_varint(block_cur)
        block_cur.take(slen)  # scriptSig
        block_cur.take(4)     # sequence

    vout_cnt, _ = read_varint(block_cur)
    for _ in range(vout_cnt):
        block_cur.take(8)  # value
        plen, _ = read_varint(block_cur)
        block_cur.take(plen)  # scriptPubKey

    if segwit:
        for _ in range(vin_cnt):
            item_cnt, _ = read_varint(block_cur)
            for _ in range(item_cnt):
                ln, _ = read_varint(block_cur)
                block_cur.take(ln)

    block_cur.take(4)  # locktime

    end = block_cur.i
    raw = block_cur.data[start:end]
    return parse_tx(raw)


###############################################################################
# Undo parsing (rev*.dat) with Bitcoin Core compression
###############################################################################


def decompress_amount(x: int) -> int:
    # Bitcoin Core DecompressAmount
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = (x % 9) + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    while e:
        n *= 10
        e -= 1
    return n


_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def _mod_sqrt_secp256k1(a: int) -> Optional[int]:
    if a == 0:
        return 0
    y = pow(a, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != a % _SECP_P:
        return None
    return y


def decompress_script(cur: Cursor) -> bytes:
    """
    Bitcoin Core CScriptCompressor:

    nSize (core varint)
      0: P2PKH (20 bytes)
      1: P2SH  (20 bytes)
      2,3: P2PK compressed pubkey (32 bytes x coord), prefix 02 or 03
      4,5: P2PK uncompressed pubkey (32 bytes x coord), y recovered via curve
      else: raw script of length (nSize - 6)
    """
    start = cur.i
    peek = cur.data[start:start+10].hex()
    n_size = read_core_varint(cur)
    end = cur.i
    used = cur.data[start:end].hex()
    # print(f"[script-varint] off={start} peek10={peek} used={used} n_size={n_size}", file=sys.stderr)

    if n_size == 0:
        h160 = cur.take(20)
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"

    if n_size == 1:
        h160 = cur.take(20)
        return b"\xa9\x14" + h160 + b"\x87"

    if n_size in (2, 3):
        x = cur.take(32)
        pubkey = bytes([n_size]) + x
        return b"\x21" + pubkey + b"\xac"

    if n_size in (4, 5):
        x_bytes = cur.take(32)
        x = int.from_bytes(x_bytes, "big")
        y2 = (pow(x, 3, _SECP_P) + 7) % _SECP_P
        y = _mod_sqrt_secp256k1(y2)
        if y is None:
            pubkey = b"\x04" + x_bytes + (b"\x00" * 32)
        else:
            want_odd = (n_size == 5)
            if (y & 1) != (1 if want_odd else 0):
                y = _SECP_P - y
            pubkey = b"\x04" + x_bytes + y.to_bytes(32, "big")
        return b"\x41" + pubkey + b"\xac"

    if n_size < 6:
        raise ValueError(f"Invalid CScriptCompressor n_size={n_size}")

    raw_len = n_size - 6
    if raw_len > cur.remaining():
        raise ValueError(
            f"CScriptCompressor raw_len too big: n_size={n_size}, raw_len={raw_len}, remaining={cur.remaining()}"
        )
    return cur.take(raw_len)


def parse_coin_from_undo(cur: Cursor) -> Dict[str, Any]:
    code_off = cur.i
    code = read_core_varint(cur)
    val_off = cur.i
    comp_value = read_core_varint(cur)
    # print(f"[coin] code_off={code_off} code={code} val_off={val_off} comp_value={comp_value} script_off={cur.i}", file=sys.stderr)
    comp_value = read_core_varint(cur)
    value_sats = decompress_amount(comp_value)
    spk = decompress_script(cur)
    return {
        "value_sats": int(value_sats),
        "script_pubkey": spk,
        "script_pubkey_hex": spk.hex(),
    }


def parse_block_undo(undo_payload: bytes, txs: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """
    Returns prevouts for txs[1:], aligned with each tx's vin order.
    Expects the undo payload for THIS block.
    """
    if not txs:
        return []

    cur = Cursor(undo_payload)

    expected_txundos = max(0, len(txs) - 1)
    txundo_cnt, _ = read_varint(cur)  # CompactSize in undo outer counts
    if txundo_cnt != expected_txundos:
        raise ValueError(f"Undo txundo count mismatch: got {txundo_cnt}, expected {expected_txundos}")

    all_prevouts: List[List[Dict[str, Any]]] = []
    for tx_index in range(1, len(txs)):
        vin_len = len(txs[tx_index]["vin"])
        inundo_cnt, _ = read_varint(cur)  # CompactSize
        if inundo_cnt != vin_len:
            raise ValueError(
                f"Undo input count mismatch for tx index {tx_index}: got {inundo_cnt}, expected {vin_len}"
            )
        prevs: List[Dict[str, Any]] = []
        for j in range(inundo_cnt):
            try:
                prevs.append(parse_coin_from_undo(cur))
            except Exception as e:
                ahead = cur.data[cur.i:cur.i + 40].hex()
                raise ValueError(
                    f"Undo coin parse failed: tx_index={tx_index}, input_index={j}, "
                    f"undo_offset={cur.i}, remaining={cur.remaining()}, next40={ahead}, err={e}"
                )
        all_prevouts.append(prevs)

    if cur.remaining() != 0:
        raise ValueError("Trailing bytes after undo payload")

    return all_prevouts


###############################################################################
# Coinbase BIP34 height
###############################################################################


def decode_bip34_height(coinbase_script_sig: bytes) -> Optional[int]:
    if not coinbase_script_sig:
        return None

    i = 0
    op = coinbase_script_sig[i]
    i += 1

    def read_n(n: int) -> Optional[bytes]:
        nonlocal i
        if i + n > len(coinbase_script_sig):
            return None
        out = coinbase_script_sig[i:i + n]
        i += n
        return out

    if 0x01 <= op <= 0x4b:
        ln = op
        data = read_n(ln)
        return int.from_bytes(data, "little") if data is not None else None

    if op == 0x4c:
        if i >= len(coinbase_script_sig):
            return None
        ln = coinbase_script_sig[i]
        i += 1
        data = read_n(ln)
        return int.from_bytes(data, "little") if data is not None else None

    if op == 0x4d:
        if i + 2 > len(coinbase_script_sig):
            return None
        ln = int.from_bytes(coinbase_script_sig[i:i + 2], "little")
        i += 2
        data = read_n(ln)
        return int.from_bytes(data, "little") if data is not None else None

    if op == 0x4e:
        if i + 4 > len(coinbase_script_sig):
            return None
        ln = int.from_bytes(coinbase_script_sig[i:i + 4], "little")
        i += 4
        data = read_n(ln)
        return int.from_bytes(data, "little") if data is not None else None

    return None


###############################################################################
# Per-transaction report (same shape as tx-mode)
###############################################################################


def build_tx_report_from_parsed(
    tx: Dict[str, Any],
    prevouts_for_tx: Optional[List[Dict[str, Any]]],
    is_coinbase: bool,
) -> Dict[str, Any]:
    vin_out: List[Dict[str, Any]] = []
    vout_out: List[Dict[str, Any]] = []

    total_in = 0
    total_out = 0

    for idx, inp in enumerate(tx["vin"]):
        prev = None
        if not is_coinbase:
            if prevouts_for_tx is None or idx >= len(prevouts_for_tx):
                raise ValueError("Missing undo prevout for a non-coinbase input")
            prev = prevouts_for_tx[idx]
            total_in += int(prev["value_sats"])

        script_sig_hex = inp["script_sig"].hex()
        script_sig_asm = disassemble_script(inp["script_sig"])

        in_type = "coinbase" if is_coinbase else "unknown"
        in_addr: Optional[str] = None
        wscript_asm: Optional[str] = None

        if not is_coinbase and prev is not None:
            in_type, in_addr, wscript_asm = classify_input_spend(
                prev["script_pubkey"], inp["script_sig"], inp["witness"]
            )

        vin_entry: Dict[str, Any] = {
            "txid": inp["txid"],
            "vout": inp["vout"],
            "sequence": inp["sequence"],
            "script_sig_hex": script_sig_hex,
            "script_asm": script_sig_asm,
            "witness": inp["witness"] if tx["segwit"] else [],
            "script_type": in_type,
            "address": in_addr,
            "relative_timelock": relative_timelock(inp["sequence"]),
        }

        if prev is not None:
            vin_entry["prevout"] = {
                "value_sats": int(prev["value_sats"]),
                "script_pubkey_hex": prev["script_pubkey_hex"],
            }

        if wscript_asm is not None and in_type in ("p2wsh", "p2sh-p2wsh"):
            vin_entry["witness_script_asm"] = wscript_asm

        vin_out.append(vin_entry)

    unknown_output = False
    dust = False

    for outp in tx["vout"]:
        spk = outp["script_pubkey"]
        spk_hex = spk.hex()
        asm = disassemble_script(spk)
        stype, addr, extra = classify_spk(spk)

        total_out += int(outp["value_sats"])

        if stype == "unknown":
            unknown_output = True
        if stype != "op_return" and int(outp["value_sats"]) < 546:
            dust = True

        entry: Dict[str, Any] = {
            "n": outp["n"],
            "value_sats": int(outp["value_sats"]),
            "script_pubkey_hex": spk_hex,
            "script_asm": asm,
            "script_type": stype,
            "address": addr,
        }
        entry.update(extra)
        vout_out.append(entry)

    if is_coinbase:
        fee = 0
    else:
        fee = total_in - total_out
        if fee < 0:
            raise ValueError("Invalid accounting: total_output_sats exceeds total_input_sats")

    fee_rate = (fee / tx["vbytes"]) if (not is_coinbase and tx["vbytes"] > 0) else 0.0

    rbf = is_rbf(tx["vin"]) if not is_coinbase else False
    lt_type, lt_val = locktime_type_value(tx["locktime"])

    segwit_savings = compute_segwit_savings(
        tx["segwit"],
        tx["witness_bytes"],
        tx["non_witness_bytes_savings"],
        tx["total_bytes"],
    )

    warnings: List[Dict[str, Any]] = []
    if not is_coinbase and (fee > 1_000_000 or fee_rate > 200):
        warnings.append({"code": "HIGH_FEE"})
    if dust:
        warnings.append({"code": "DUST_OUTPUT"})
    if unknown_output:
        warnings.append({"code": "UNKNOWN_OUTPUT_SCRIPT"})
    if rbf:
        warnings.append({"code": "RBF_SIGNALING"})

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
        "vin": vin_out,
        "vout": vout_out,
        "warnings": warnings,
    }


###############################################################################
# Helpers for matching blk <-> rev (order not guaranteed)
###############################################################################


def parse_block_for_matching(block_payload: bytes) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    Parse header + all txs, and verify merkle root.
    Returns (hdr, txs). Raises on parse/merkle mismatch.
    """
    bcur = Cursor(block_payload)
    hdr = parse_block_header(bcur)
    header_merkle_le = hdr["merkle_root_le"]

    tx_count, _ = read_varint(bcur)
    txs: List[Dict[str, Any]] = []
    txid_les: List[bytes] = []

    for _ in range(tx_count):
        tx = parse_tx_from_block_stream(bcur)
        txs.append(tx)
        txid_les.append(bytes.fromhex(tx["txid"])[::-1])

    if bcur.remaining() != 0:
        raise ValueError("Trailing bytes after block transactions")

    computed_merkle_le = merkle_root_from_txids(txid_les)
    if computed_merkle_le != header_merkle_le:
        raise ValueError("Merkle mismatch")

    if not txs:
        raise ValueError("Block has zero transactions")

    return hdr, txs


def quick_undo_txundo_count(undo_payload: bytes) -> int:
    """
    Read only the first CompactSize from undo payload (txundo count).
    """
    cur = Cursor(undo_payload)
    v, _ = read_varint(cur)
    return int(v)


def find_matching_undo_index(
    txs: List[Dict[str, Any]],
    rev_payloads: List[bytes],
    unused_indices: set,
) -> int:
    """
    Find a rev payload that matches this block's tx shape.
    Matching criteria:
      - txundo_cnt == len(txs)-1
      - parse_block_undo succeeds fully (including per-tx vin counts and end-of-buffer)
    Returns the matching rev index, or raises if none found.
    """
    expected = max(0, len(txs) - 1)

    # First pass: only candidates with matching outer count
    candidates: List[int] = []
    for j in unused_indices:
        try:
            if quick_undo_txundo_count(rev_payloads[j]) == expected:
                candidates.append(j)
        except Exception:
            continue

    # Try full shape parse
    last_err = None
    for j in candidates:
        try:
            parse_block_undo(rev_payloads[j], txs)
            return j
        except Exception as e:
            last_err = (j, str(e))
    # print("[match-debug] best candidate failed:", last_err, file=sys.stderr)

    # Fallback: if quick count pass missed due to corruption, try all remaining (still small)
    for j in list(unused_indices):
        try:
            parse_block_undo(rev_payloads[j], txs)
            return j
        except Exception:
            continue
    
    expected = max(0, len(txs) - 1)

    good_cnt = 0
    sample_vals = []
    for j in list(unused_indices)[:20]:
        try:
            v = quick_undo_txundo_count(rev_payloads[j])
            sample_vals.append((j, v))
            if v == expected:
                good_cnt += 1
        except Exception:
            sample_vals.append((j, None))

    # print(f"[match-debug] expected txundo={expected} candidates_with_same_count={good_cnt}", file=sys.stderr)
    # print(f"[match-debug] first20 txundo_cnt values: {sample_vals}", file=sys.stderr)

    raise ValueError("No matching undo record found for this block")


###############################################################################
# One block analysis (block payload + matched undo payload)
###############################################################################


def analyze_one_block(block_payload: bytes, undo_payload: bytes) -> Dict[str, Any]:
    bcur = Cursor(block_payload)

    hdr = parse_block_header(bcur)
    header_merkle_le = hdr["merkle_root_le"]

    tx_count, _ = read_varint(bcur)

    txs: List[Dict[str, Any]] = []
    txid_les: List[bytes] = []

    for _ in range(tx_count):
        tx = parse_tx_from_block_stream(bcur)
        txs.append(tx)
        txid_les.append(bytes.fromhex(tx["txid"])[::-1])

    if bcur.remaining() != 0:
        raise ValueError("Trailing bytes after block transactions")

    computed_merkle_le = merkle_root_from_txids(txid_les)
    if computed_merkle_le != header_merkle_le:
        return error(
            "MERKLE_MISMATCH",
            f"Computed merkle root {rev_hex(computed_merkle_le)} does not match header {hdr['merkle_root']}",
        )

    if not txs:
        raise ValueError("Block has zero transactions")

    prevouts_by_tx = parse_block_undo(undo_payload, txs)

    # Coinbase checks
    coinbase_tx = txs[0]
    if len(coinbase_tx["vin"]) != 1:
        raise ValueError("Coinbase must have exactly one input")
    cb_in = coinbase_tx["vin"][0]
    if cb_in["txid"] != "00" * 32 or int(cb_in["vout"]) != 0xFFFFFFFF:
        raise ValueError("First transaction is not a valid coinbase (bad outpoint)")

    cb_script = cb_in["script_sig"]
    cb_height = decode_bip34_height(cb_script)
    cb_total_out = sum(int(o["value_sats"]) for o in coinbase_tx["vout"])

    tx_reports: List[Dict[str, Any]] = []
    total_fees = 0
    total_weight = 0
    total_vbytes_noncb = 0
    script_type_summary: Dict[str, int] = {}

    for i, tx in enumerate(txs):
        is_cb = (i == 0)
        prevs = None if is_cb else prevouts_by_tx[i - 1]

        rep = build_tx_report_from_parsed(tx, prevs, is_coinbase=is_cb)
        tx_reports.append(rep)

        total_weight += int(tx["weight"])

        for outp in rep["vout"]:
            st = outp.get("script_type") or "unknown"
            script_type_summary[st] = script_type_summary.get(st, 0) + 1

        if not is_cb:
            total_fees += int(rep["fee_sats"])
            total_vbytes_noncb += int(rep["vbytes"])

    avg_fee_rate = (total_fees / total_vbytes_noncb) if total_vbytes_noncb > 0 else 0.0

    return {
        "ok": True,
        "mode": "block",
        "block_header": {
            "version": hdr["version"],
            "prev_block_hash": hdr["prev_block_hash"],
            "merkle_root": hdr["merkle_root"],
            "merkle_root_valid": True,
            "timestamp": hdr["timestamp"],
            "bits": hdr["bits"],
            "nonce": hdr["nonce"],
            "block_hash": hdr["block_hash"],
        },
        "tx_count": int(tx_count),
        "coinbase": {
            "bip34_height": cb_height,
            "coinbase_script_hex": cb_script.hex(),
            "total_output_sats": int(cb_total_out),
        },
        "transactions": tx_reports,
        "block_stats": {
            "total_fees_sats": int(total_fees),
            "total_weight": int(total_weight),
            "avg_fee_rate_sat_vb": round(float(avg_fee_rate), 2),
            "script_type_summary": script_type_summary,
        },
    }


###############################################################################
# Entry: parse all records, match each block to correct undo, write JSONs
###############################################################################


def analyze_block_files(blk_path: str, rev_path: str, xor_path: str) -> Dict[str, Any]:
    ensure_out_dir()

    key = load_xor_key(xor_path)

    blk_raw = read_file_bytes(blk_path)
    rev_raw = read_file_bytes(rev_path)

    if len(blk_raw) < 4:
        return error("INVALID_BLOCK_FILES", "blk file too small")
    magic = blk_raw[:4]

    blk_records = parse_core_records(blk_raw)

    # rev files may have padding; resync by magic
    rev_records = parse_core_records_resync(rev_raw, magic)
    # print("blk_records:", len(blk_records), file=sys.stderr)
    # print("rev_records:", len(rev_records), file=sys.stderr)

    # for k in range(min(5, len(rev_records))):
    #     print("rev_record", k, "size", len(rev_records[k]), file=sys.stderr)

    if not blk_records or not rev_records:
        return error("MISSING_RECORDS", "No block/undo records found")

    # Decode XOR per record
    blk_payloads = [xor_decode(r, key) for r in blk_records]
    rev_payloads = [xor_decode(r, key) for r in rev_records]

    unused_rev_indices = set(range(len(rev_payloads)))

    # For each block, find the matching undo record by shape
    for i, block_payload in enumerate(blk_payloads):
        try:
            _hdr, txs = parse_block_for_matching(block_payload)
        except Exception as e:
            return error("INVALID_BLOCK", f"Block parse failed at blk_index={i}: {e}")

        try:
            j = find_matching_undo_index(txs, rev_payloads, unused_rev_indices)
        except Exception as e:
            return error("INVALID_BLOCK", f"Undo match failed for blk_index={i}: {e}")

        unused_rev_indices.remove(j)

        try:
            report = analyze_one_block(block_payload, rev_payloads[j])
        except Exception as e:
            return error("INVALID_BLOCK", f"Block analysis failed at blk_index={i}, rev_index={j}: {e}")

        if not report.get("ok"):
            return report

        block_hash = report["block_header"]["block_hash"]
        out_path = os.path.join("out", f"{block_hash}.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False)
        
        if i == 0:
            break

    return {"ok": True}


###############################################################################
# Main
###############################################################################


def main(argv: List[str]) -> int:
    if len(argv) < 4:
        print(
            json.dumps(
                error(
                    "INVALID_ARGS",
                    "Usage: python -m chain_lens.analyze_block <blk.dat> <rev.dat> <xor.dat>",
                )
            )
        )
        return 1

    blk_path, rev_path, xor_path = argv[1], argv[2], argv[3]
    out = analyze_block_files(blk_path, rev_path, xor_path)

    # Block mode: do not print reports; only print structured error on failure
    if not out.get("ok"):
        print(json.dumps(out, ensure_ascii=False))
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))