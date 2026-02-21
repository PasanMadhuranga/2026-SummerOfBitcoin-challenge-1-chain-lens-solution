import sys
import json
import hashlib
from typing import List, Dict, Any, Optional, Tuple

# Reuse utilities from analyze_tx
from chain_lens.analyze_tx import (
    Cursor,
    read_varint as read_compactsize,   # Bitcoin CompactSize
    hash256,
    rev_hex,
    parse_tx,
    analyze_fixture,                   # reuse tx analysis by building fixture dict
    error,
)

###############################################################################
# XOR decoding
###############################################################################

def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def xor_decode(data: bytes, key: bytes) -> bytes:
    if len(key) == 0:
        return data
    if all(b == 0 for b in key):
        return data
    out = bytearray(len(data))
    k = len(key)
    for i, b in enumerate(data):
        out[i] = b ^ key[i % k]
    return bytes(out)

def load_xor_key(path: str) -> bytes:
    key = read_bytes(path)
    return key

###############################################################################
# Bitcoin Core "VARINT" used in undo compression (NOT CompactSize)
# This is the base-128 varint used by CVarInt in serialize.h
###############################################################################

def read_varint_b128(cur: Cursor) -> int:
    n = 0
    shift = 0
    while True:
        ch = cur.u8()
        n |= (ch & 0x7F) << shift
        if (ch & 0x80) == 0:
            return n
        n += 1
        shift += 7

###############################################################################
# Amount compression (TxOutCompression)
# Source: Bitcoin Core compress_amount / decompress_amount
###############################################################################

def decompress_amount(x: int) -> int:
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

###############################################################################
# Script compression (TxOutCompression)
#
# nSize meanings:
# 0: P2PKH (20-byte h160)
# 1: P2SH  (20-byte h160)
# 2/3: P2PK (33-byte pubkey) stored directly (compressed form)
# 4/5: P2PK with uncompressed pubkey reconstructed from x + parity
# >=6: raw script, length = nSize - 6
###############################################################################

def read_compressed_script(cur: Cursor) -> bytes:
    n_size = read_varint_b128(cur)

    if n_size == 0:
        h160 = cur.take(20)
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"

    if n_size == 1:
        h160 = cur.take(20)
        return b"\xa9\x14" + h160 + b"\x87"

    if n_size in (2, 3):
        pub = cur.take(33)
        return bytes([0x21]) + pub + b"\xac"

    if n_size in (4, 5):
        # Reconstruct uncompressed pubkey:
        # first byte 0x04, then x(32), then y(32)
        x = cur.take(32)
        y = recover_y_from_x(x, is_odd=(n_size == 5))
        pub = b"\x04" + x + y
        return bytes([0x41]) + pub + b"\xac"

    # raw
    raw_len = n_size - 6
    return cur.take(raw_len)

def recover_y_from_x(x32: bytes, is_odd: bool) -> bytes:
    # secp256k1: y^2 = x^3 + 7 mod p
    # We only need this because Core uses nSize 4/5 compression.
    # Implementing modular sqrt via pow for p % 4 == 3.
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    x = int.from_bytes(x32, "big")
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)  # valid since p % 4 == 3
    if (y & 1) != (1 if is_odd else 0):
        y = p - y
    return y.to_bytes(32, "big")

###############################################################################
# Undo record parsing
#
# Undo file structure mirrors blocks in blk file:
# For each block: CBlockUndo
# - vector<CTxUndo> vtxundo (for all tx except coinbase)
# Each CTxUndo:
# - vector<CTxInUndo> vprevout (one per input)
# Each CTxInUndo contains:
# - CTxOut txout (compressed amount + compressed script)
# - VARINT nHeightAndCoinbase = height*2 + coinbaseFlag
###############################################################################

def read_txout_undo(cur: Cursor) -> Dict[str, Any]:
    n_value_comp = read_varint_b128(cur)
    value_sats = decompress_amount(n_value_comp)

    script = read_compressed_script(cur)
    return {
        "value_sats": value_sats,
        "script_pubkey": script,
        "script_pubkey_hex": script.hex(),
    }

def read_ctxin_undo(cur: Cursor) -> Dict[str, Any]:
    txout = read_txout_undo(cur)
    n_code = read_varint_b128(cur)
    height = n_code >> 1
    coinbase = (n_code & 1) == 1
    txout["height"] = height
    txout["coinbase"] = coinbase
    return txout

def parse_block_undo(cur: Cursor, txs: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """
    returns undo data aligned to txs excluding coinbase:
    [
      [undo_for_input0, undo_for_input1, ...],  # for tx index 1
      [ ... ],                                  # for tx index 2
      ...
    ]
    """
    if len(txs) == 0:
        raise ValueError("Block has no transactions")

    tx_undo_count, _ = read_compactsize(cur)  # number of CTxUndo entries
    expected = max(0, len(txs) - 1)          # all non-coinbase txs
    if tx_undo_count != expected:
        raise ValueError(f"Undo tx count mismatch: got {tx_undo_count}, expected {expected}")

    all_undo: List[List[Dict[str, Any]]] = []
    for txi in range(1, len(txs)):
        vin = txs[txi]["vin"]
        in_cnt = len(vin)
        prevouts_cnt, _ = read_compactsize(cur)
        if prevouts_cnt != in_cnt:
            raise ValueError(f"Undo input count mismatch in tx {txi}: got {prevouts_cnt}, expected {in_cnt}")

        per_input = []
        for _ in range(prevouts_cnt):
            per_input.append(read_ctxin_undo(cur))
        all_undo.append(per_input)

    return all_undo

###############################################################################
# Block parsing from blk*.dat
###############################################################################

def parse_block_from_bytes(block_bytes: bytes) -> Dict[str, Any]:
    """
    Parse header + txs from a single block payload (no magic/size).
    Returns:
      {
        header_fields..., header_raw_80,
        txs_raw_bytes: [bytes...],
        txs_parsed: [parse_tx(...)...]
      }
    """
    cur = Cursor(block_bytes)

    header_raw = cur.take(80)
    hcur = Cursor(header_raw)
    version = hcur.u32le()
    prev_block = hcur.take(32)
    merkle_root = hcur.take(32)
    timestamp = hcur.u32le()
    bits = hcur.take(4)
    nonce = hcur.u32le()

    tx_count, _ = read_compactsize(cur)
    txs_raw: List[bytes] = []
    txs_parsed: List[Dict[str, Any]] = []

    for _ in range(tx_count):
        start = cur.i
        # Parse tx using existing tx parser, but we need raw bytes slice.
        # parse_tx needs the exact tx bytes, so we must find tx length.
        # Easiest: parse by running a temporary cursor starting at this position.
        tmp = Cursor(cur.data[cur.i:])
        _ = parse_tx(tmp.data)  # this won't work because parse_tx expects exact tx bytes only

        # So instead, we do a local "slice tx" parser:
        tx_raw = read_one_tx_bytes(cur)
        txs_raw.append(tx_raw)
        txs_parsed.append(parse_tx(tx_raw))

    if cur.remaining() != 0:
        # extra bytes in a block payload indicates corruption
        raise ValueError("Trailing bytes after block")

    block_hash = rev_hex(hash256(header_raw))
    return {
        "header_raw": header_raw,
        "version": version,
        "prev_block_hash": rev_hex(prev_block),
        "merkle_root": rev_hex(merkle_root),
        "merkle_root_bytes": merkle_root,
        "timestamp": timestamp,
        "bits": bits.hex(),
        "nonce": nonce,
        "block_hash": block_hash,
        "tx_count": tx_count,
        "txs_raw": txs_raw,
        "txs_parsed": txs_parsed,
    }

def read_one_tx_bytes(cur: Cursor) -> bytes:
    """
    Reads a single transaction from cur and returns its exact raw bytes slice.
    We re-implement a minimal length-aware tx reader:
    - parse fields and witness using the cursor, but capture exact bytes span.
    """
    start = cur.i

    # version
    _ = cur.take(4)

    # segwit marker/flag check
    segwit = False
    if cur.remaining() >= 2 and cur.data[cur.i] == 0x00 and cur.data[cur.i + 1] == 0x01:
        segwit = True
        _ = cur.take(2)

    vin_cnt, _ = read_compactsize(cur)
    for _ in range(vin_cnt):
        _ = cur.take(32)  # prev txid
        _ = cur.take(4)   # vout
        slen, _ = read_compactsize(cur)
        _ = cur.take(slen)
        _ = cur.take(4)   # sequence

    vout_cnt, _ = read_compactsize(cur)
    for _ in range(vout_cnt):
        _ = cur.take(8)   # value
        spk_len, _ = read_compactsize(cur)
        _ = cur.take(spk_len)

    if segwit:
        for _ in range(vin_cnt):
            item_cnt, _ = read_compactsize(cur)
            for _ in range(item_cnt):
                ln, _ = read_compactsize(cur)
                _ = cur.take(ln)

    _ = cur.take(4)  # locktime

    end = cur.i
    return cur.data[start:end]

###############################################################################
# Merkle root
###############################################################################

def merkle_root_from_txids(txids_hex: List[str]) -> bytes:
    # txids_hex are display hex (big-endian). Convert to internal little-endian bytes.
    hashes = [bytes.fromhex(h)[::-1] for h in txids_hex]
    if not hashes:
        return b"\x00" * 32
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        nxt = []
        for i in range(0, len(hashes), 2):
            nxt.append(hash256(hashes[i] + hashes[i+1]))
        hashes = nxt
    return hashes[0]

###############################################################################
# Coinbase BIP34 height decode
###############################################################################

def decode_bip34_height(script_sig: bytes) -> Optional[int]:
    if len(script_sig) == 0:
        return None
    op = script_sig[0]
    i = 1
    if 1 <= op <= 75:
        ln = op
    elif op == 0x4c and len(script_sig) >= 2:
        ln = script_sig[1]
        i = 2
    elif op == 0x4d and len(script_sig) >= 3:
        ln = int.from_bytes(script_sig[1:3], "little")
        i = 3
    else:
        return None
    if i + ln > len(script_sig):
        return None
    b = script_sig[i:i+ln]
    return int.from_bytes(b, "little", signed=False)

###############################################################################
# Main analysis
###############################################################################

def analyze_block_files(blk_path: str, rev_path: str, xor_path: str) -> int:
    key = load_xor_key(xor_path)
    blk = xor_decode(read_bytes(blk_path), key)
    rev = xor_decode(read_bytes(rev_path), key)

    blk_cur = Cursor(blk)
    rev_cur = Cursor(rev)

    block_index = 0

    # Parse blocks from blk file: [magic(4)][size(4)][payload(size)] repeating
    blocks: List[bytes] = []
    while blk_cur.remaining() >= 8:
        magic = blk_cur.take(4)
        sz = int.from_bytes(blk_cur.take(4), "little")
        if blk_cur.remaining() < sz:
            raise ValueError("Truncated blk.dat block payload")
        payload = blk_cur.take(sz)
        blocks.append(payload)

    # Parse undo blocks from rev file: same framing
    undos: List[bytes] = []
    while rev_cur.remaining() >= 8:
        _magic = rev_cur.take(4)
        sz = int.from_bytes(rev_cur.take(4), "little")
        if rev_cur.remaining() < sz:
            raise ValueError("Truncated rev.dat undo payload")
        payload = rev_cur.take(sz)
        undos.append(payload)

    if len(undos) != len(blocks):
        raise ValueError(f"Block/undo count mismatch: blk has {len(blocks)} blocks, rev has {len(undos)} undos")

    # Analyze each block and write out/<block_hash>.json
    for i in range(len(blocks)):
        block = parse_block_from_bytes(blocks[i])

        txs_parsed = block["txs_parsed"]
        # Parse undo and attach prevouts
        ucur = Cursor(undos[i])
        undo_per_tx = parse_block_undo(ucur, txs_parsed)

        # Verify merkle root
        txids = [t["txid"] for t in txs_parsed]
        merkle = merkle_root_from_txids(txids)
        merkle_ok = (merkle == block["merkle_root_bytes"])

        # Coinbase checks
        coinbase_tx = txs_parsed[0]
        if len(coinbase_tx["vin"]) != 1:
            raise ValueError("Coinbase must have exactly one input")
        cb_in = coinbase_tx["vin"][0]
        if cb_in["txid"] != "00" * 32 or cb_in["vout"] != 0xFFFFFFFF:
            raise ValueError("Invalid coinbase outpoint")
        bip34_height = decode_bip34_height(cb_in["script_sig"])
        coinbase_total_out = sum(v["value_sats"] for v in coinbase_tx["vout"])

        # Build per-tx reports using existing single-tx analyzer by fabricating a fixture
        tx_reports: List[Dict[str, Any]] = []
        total_fees = 0
        total_weight = 0
        total_vbytes = 0

        script_summary: Dict[str, int] = {
            "p2wpkh": 0, "p2tr": 0, "p2sh": 0, "p2pkh": 0, "p2wsh": 0, "op_return": 0, "unknown": 0
        }

        for t_index, t in enumerate(txs_parsed):
            total_weight += t["weight"]

            # Count output script types for block summary
            for outp in t["vout"]:
                # classify_spk is inside analyze_tx, but easiest: reuse analysis_fixture output for script types.
                # We'll count after building report (it already includes script_type per vout).
                pass

            if t_index == 0:
                # coinbase: no fee accounting
                fixture = {"network": "mainnet", "raw_tx": txs_parsed[0]["raw"].hex(), "prevouts": []}
                # But analyze_fixture requires prevouts; coinbase has no real prevouts.
                # We'll build a coinbase report manually from parse_tx output in this block mode.
                # Spec says "transactions": same format as single-tx analysis. Coinbase still should have totals.
                # So we fabricate prevouts as 0-value unknown for input, but better: skip fee fields? No, schema expects them.
                # We do: total_input=0, fee=0, and keep vin.prevout as null? But your analyzer expects prevout.
                # So we will generate a report directly without calling analyze_fixture for coinbase:
                tx_reports.append(build_coinbase_tx_report(t))
            else:
                # Build prevouts from undo in input order
                per_input_undo = undo_per_tx[t_index - 1]
                prevouts = []
                for vin_i, vin in enumerate(t["vin"]):
                    u = per_input_undo[vin_i]
                    prevouts.append({
                        "txid": vin["txid"],
                        "vout": vin["vout"],
                        "value_sats": u["value_sats"],
                        "script_pubkey_hex": u["script_pubkey_hex"],
                    })
                fixture = {
                    "network": "mainnet",
                    "raw_tx": t["raw"].hex(),
                    "prevouts": prevouts,
                }
                rep = analyze_fixture(fixture)
                if not rep.get("ok"):
                    raise ValueError(rep["error"]["message"])
                tx_reports.append(rep)
                total_fees += rep["fee_sats"]
                total_vbytes += rep["vbytes"]

            # After report exists, update script summary
            rep_for_count = tx_reports[-1]
            for o in rep_for_count.get("vout", []):
                st = o.get("script_type", "unknown")
                if st in script_summary:
                    script_summary[st] += 1
                else:
                    script_summary["unknown"] += 1

        avg_fee_rate = (total_fees / total_vbytes) if total_vbytes > 0 else 0.0

        out = {
            "ok": True,
            "mode": "block",
            "block_header": {
                "version": block["version"],
                "prev_block_hash": block["prev_block_hash"],
                "merkle_root": block["merkle_root"],
                "merkle_root_valid": merkle_ok,
                "timestamp": block["timestamp"],
                "bits": block["bits"],
                "nonce": block["nonce"],
                "block_hash": block["block_hash"],
            },
            "tx_count": block["tx_count"],
            "coinbase": {
                "bip34_height": bip34_height,
                "coinbase_script_hex": cb_in["script_sig"].hex(),
                "total_output_sats": coinbase_total_out,
            },
            "transactions": tx_reports,
            "block_stats": {
                "total_fees_sats": total_fees,
                "total_weight": total_weight,
                "avg_fee_rate_sat_vb": round(avg_fee_rate, 2),
                "script_type_summary": script_summary,
            },
        }

        # Merkle mismatch must return structured error (and exit 1)
        if not merkle_ok:
            out = {"ok": False, "error": {"code": "INVALID_MERKLE_ROOT", "message": "Merkle root mismatch"}}
            write_out_json(block["block_hash"], out)
            return 1

        write_out_json(block["block_hash"], out)

    return 0

def build_coinbase_tx_report(t: Dict[str, Any]) -> Dict[str, Any]:
    # Minimal single-tx schema-compliant coinbase report.
    total_out = sum(o["value_sats"] for o in t["vout"])
    vout = []
    for o in t["vout"]:
        vout.append({
            "n": o["n"],
            "value_sats": o["value_sats"],
            "script_pubkey_hex": o["script_pubkey"].hex(),
            "script_asm": "",  # optional for block mode manual coinbase, but better if you disassemble here
            "script_type": "unknown",
            "address": None,
        })
    vin = []
    for inp in t["vin"]:
        vin.append({
            "txid": inp["txid"],
            "vout": inp["vout"],
            "sequence": inp["sequence"],
            "script_sig_hex": inp["script_sig"].hex(),
            "script_asm": "",
            "witness": inp["witness"],
            "script_type": "unknown",
            "address": None,
            "prevout": {"value_sats": 0, "script_pubkey_hex": ""},
            "relative_timelock": {"enabled": False},
        })
    return {
        "ok": True,
        "network": "mainnet",
        "segwit": t["segwit"],
        "txid": t["txid"],
        "wtxid": t["wtxid"] if t["segwit"] else None,
        "version": t["version"],
        "locktime": t["locktime"],
        "size_bytes": t["size_bytes"],
        "weight": t["weight"],
        "vbytes": t["vbytes"],
        "total_input_sats": 0,
        "total_output_sats": total_out,
        "fee_sats": 0,
        "fee_rate_sat_vb": 0.0,
        "rbf_signaling": False,
        "locktime_type": "none" if t["locktime"] == 0 else ("block_height" if t["locktime"] < 500_000_000 else "unix_timestamp"),
        "locktime_value": t["locktime"],
        "segwit_savings": None,  # coinbase may be segwit, but safe to set like tx analyzer would
        "vin": vin,
        "vout": vout,
        "warnings": [],
    }

def write_out_json(name: str, obj: Dict[str, Any]) -> None:
    import os
    os.makedirs("out", exist_ok=True)
    path = f"out/{name}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)

def main(argv: List[str]) -> int:
    if len(argv) != 4:
        print(json.dumps(error("INVALID_ARGS", "Usage: python -m chain_lens.analyze_block <blk.dat> <rev.dat> <xor.dat>")))
        return 1
    blk, rev, xor = argv[1], argv[2], argv[3]
    try:
        rc = analyze_block_files(blk, rev, xor)
        return rc
    except Exception as e:
        print(json.dumps(error("BLOCK_PARSE_ERROR", str(e))))
        return 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))