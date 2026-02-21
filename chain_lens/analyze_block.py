import sys
import json
from typing import List, Dict, Any, Optional, Tuple

# Reuse utilities from analyze_tx
from chain_lens.analyze_tx import (
    Cursor,
    read_varint as read_compactsize,  # CompactSize
    hash256,
    rev_hex,
    parse_tx,
    analyze_fixture,
    error,
    disassemble_script,
    classify_spk,
    is_rbf,
    locktime_type_value,
    relative_timelock,
    compute_segwit_savings,
)

###############################################################################
# XOR decoding
###############################################################################

def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def xor_decode(data: bytes, key: bytes) -> bytes:
    if not key or all(b == 0 for b in key):
        return data
    out = bytearray(len(data))
    k = len(key)
    for i, b in enumerate(data):
        out[i] = b ^ key[i % k]
    return bytes(out)

def load_xor_key(path: str) -> bytes:
    return read_bytes(path)

###############################################################################
# Bitcoin Core base-128 varint used in undo compression (NOT CompactSize)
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
###############################################################################

def recover_y_from_x(x32: bytes, is_odd: bool) -> bytes:
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    x = int.from_bytes(x32, "big")
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)  # p % 4 == 3 for secp256k1
    if (y & 1) != (1 if is_odd else 0):
        y = p - y
    return y.to_bytes(32, "big")

def read_compressed_script(cur: Cursor) -> bytes:
    n_size = read_varint_b128(cur)

    if n_size == 0:
        h160 = cur.take(20)
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"  # P2PKH

    if n_size == 1:
        h160 = cur.take(20)
        return b"\xa9\x14" + h160 + b"\x87"          # P2SH

    if n_size in (2, 3):
        pub = cur.take(33)
        return bytes([0x21]) + pub + b"\xac"          # P2PK (compressed pubkey)

    if n_size in (4, 5):
        x = cur.take(32)
        y = recover_y_from_x(x, is_odd=(n_size == 5))
        pub = b"\x04" + x + y
        return bytes([0x41]) + pub + b"\xac"          # P2PK (uncompressed pubkey)

    raw_len = n_size - 6
    return cur.take(raw_len)

###############################################################################
# Undo record parsing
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
    txout["height"] = n_code >> 1
    txout["coinbase"] = (n_code & 1) == 1
    return txout

def parse_block_undo(cur: Cursor, txs: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    if not txs:
        raise ValueError("Block has no transactions")

    tx_undo_count, _ = read_compactsize(cur)
    expected = max(0, len(txs) - 1)
    if tx_undo_count != expected:
        raise ValueError(f"Undo tx count mismatch: got {tx_undo_count}, expected {expected}")

    all_undo: List[List[Dict[str, Any]]] = []
    for txi in range(1, len(txs)):
        vin = txs[txi]["vin"]
        prevouts_cnt, _ = read_compactsize(cur)
        if prevouts_cnt != len(vin):
            raise ValueError(f"Undo input count mismatch in tx {txi}: got {prevouts_cnt}, expected {len(vin)}")

        per_input: List[Dict[str, Any]] = []
        for _ in range(prevouts_cnt):
            per_input.append(read_ctxin_undo(cur))
        all_undo.append(per_input)

    return all_undo

###############################################################################
# Block parsing from blk*.dat payload
###############################################################################

def read_one_tx_bytes(cur: Cursor) -> bytes:
    start = cur.i

    _ = cur.take(4)  # version

    segwit = False
    if cur.remaining() >= 2 and cur.data[cur.i] == 0x00 and cur.data[cur.i + 1] == 0x01:
        segwit = True
        _ = cur.take(2)  # marker+flag

    vin_cnt, _ = read_compactsize(cur)
    for _ in range(vin_cnt):
        _ = cur.take(32)
        _ = cur.take(4)
        slen, _ = read_compactsize(cur)
        _ = cur.take(slen)
        _ = cur.take(4)

    vout_cnt, _ = read_compactsize(cur)
    for _ in range(vout_cnt):
        _ = cur.take(8)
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

def parse_block_from_bytes(block_bytes: bytes) -> Dict[str, Any]:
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
    txs_parsed: List[Dict[str, Any]] = []

    for _ in range(tx_count):
        tx_raw = read_one_tx_bytes(cur)
        txs_parsed.append(parse_tx(tx_raw))

    if cur.remaining() != 0:
        raise ValueError("Trailing bytes after block")

    block_hash = rev_hex(hash256(header_raw))
    return {
        "version": version,
        "prev_block_hash": rev_hex(prev_block),
        "merkle_root": rev_hex(merkle_root),
        "merkle_root_bytes": merkle_root,  # internal byte order as stored in header
        "timestamp": timestamp,
        "bits": bits.hex(),
        "nonce": nonce,
        "block_hash": block_hash,
        "tx_count": tx_count,
        "txs_parsed": txs_parsed,
    }

###############################################################################
# Merkle root
###############################################################################

def merkle_root_from_txids(txids_hex: List[str]) -> bytes:
    hashes = [bytes.fromhex(h)[::-1] for h in txids_hex]  # display -> internal
    if not hashes:
        return b"\x00" * 32
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        nxt = []
        for i in range(0, len(hashes), 2):
            nxt.append(hash256(hashes[i] + hashes[i + 1]))
        hashes = nxt
    return hashes[0]

###############################################################################
# Coinbase BIP34 height decode
###############################################################################

def decode_bip34_height(script_sig: bytes) -> Optional[int]:
    if not script_sig:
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
    return int.from_bytes(script_sig[i:i + ln], "little", signed=False)

###############################################################################
# Coinbase tx report (full patch)
###############################################################################

def build_coinbase_tx_report(t: Dict[str, Any]) -> Dict[str, Any]:
    total_out = sum(o["value_sats"] for o in t["vout"])

    vout_out: List[Dict[str, Any]] = []
    unknown_output = False
    dust = False

    for o in t["vout"]:
        spk: bytes = o["script_pubkey"]
        stype, addr, extra = classify_spk(spk)
        if stype == "unknown":
            unknown_output = True
        if stype != "op_return" and o["value_sats"] < 546:
            dust = True

        entry: Dict[str, Any] = {
            "n": o["n"],
            "value_sats": o["value_sats"],
            "script_pubkey_hex": spk.hex(),
            "script_asm": disassemble_script(spk),
            "script_type": stype,
            "address": addr,
        }
        entry.update(extra)
        vout_out.append(entry)

    vin_out: List[Dict[str, Any]] = []
    for inp in t["vin"]:
        ss: bytes = inp["script_sig"]
        vin_out.append({
            "txid": inp["txid"],
            "vout": inp["vout"],
            "sequence": inp["sequence"],
            "script_sig_hex": ss.hex(),
            "script_asm": disassemble_script(ss),
            "witness": inp["witness"] if t["segwit"] else [],
            "script_type": "unknown",
            "address": None,
            "prevout": {"value_sats": 0, "script_pubkey_hex": ""},
            "relative_timelock": relative_timelock(inp["sequence"]),
        })

    rbf = is_rbf(t["vin"])
    lt_type, lt_val = locktime_type_value(t["locktime"])

    segwit_savings = compute_segwit_savings(
        t["segwit"],
        t.get("witness_bytes", 0),
        t.get("non_witness_bytes_savings", t["size_bytes"]),
        t["size_bytes"],
    )

    warnings: List[Dict[str, Any]] = []
    if dust:
        warnings.append({"code": "DUST_OUTPUT"})
    if unknown_output:
        warnings.append({"code": "UNKNOWN_OUTPUT_SCRIPT"})
    if rbf:
        warnings.append({"code": "RBF_SIGNALING"})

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
        "rbf_signaling": rbf,
        "locktime_type": lt_type,
        "locktime_value": lt_val,
        "segwit_savings": segwit_savings if t["segwit"] else None,
        "vin": vin_out,
        "vout": vout_out,
        "warnings": warnings,
    }

###############################################################################
# Output writing
###############################################################################

def write_out_json(name: str, obj: Dict[str, Any]) -> None:
    import os
    os.makedirs("out", exist_ok=True)
    path = f"out/{name}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)

###############################################################################
# Main analysis
###############################################################################

def analyze_block_files(blk_path: str, rev_path: str, xor_path: str) -> int:
    key = load_xor_key(xor_path)
    blk = xor_decode(read_bytes(blk_path), key)
    rev = xor_decode(read_bytes(rev_path), key)

    blk_cur = Cursor(blk)
    rev_cur = Cursor(rev)

    # Parse blocks from blk file: [magic(4)][size(4)][payload(size)] repeating
    blocks: List[bytes] = []
    while blk_cur.remaining() >= 8:
        _magic = blk_cur.take(4)
        sz = int.from_bytes(blk_cur.take(4), "little")
        if blk_cur.remaining() < sz:
            raise ValueError("Truncated blk.dat block payload")
        blocks.append(blk_cur.take(sz))

    # Parse undo blocks from rev file: same framing
    undos: List[bytes] = []
    while rev_cur.remaining() >= 8:
        _magic = rev_cur.take(4)
        sz = int.from_bytes(rev_cur.take(4), "little")
        if rev_cur.remaining() < sz:
            raise ValueError("Truncated rev.dat undo payload")
        undos.append(rev_cur.take(sz))

    if len(undos) != len(blocks):
        raise ValueError(f"Block/undo count mismatch: blk has {len(blocks)} blocks, rev has {len(undos)} undos")

    for i in range(len(blocks)):
        block = parse_block_from_bytes(blocks[i])
        txs_parsed = block["txs_parsed"]

        # Undo for this block
        ucur = Cursor(undos[i])
        undo_per_tx = parse_block_undo(ucur, txs_parsed)

        # Merkle root verify
        txids = [t["txid"] for t in txs_parsed]
        merkle = merkle_root_from_txids(txids)
        merkle_ok = (merkle == block["merkle_root_bytes"])

        # Coinbase checks + BIP34
        coinbase_tx = txs_parsed[0]
        if len(coinbase_tx["vin"]) != 1:
            raise ValueError("Coinbase must have exactly one input")
        cb_in = coinbase_tx["vin"][0]
        if cb_in["txid"] != "00" * 32 or cb_in["vout"] != 0xFFFFFFFF:
            raise ValueError("Invalid coinbase outpoint")
        bip34_height = decode_bip34_height(cb_in["script_sig"])
        coinbase_total_out = sum(v["value_sats"] for v in coinbase_tx["vout"])

        tx_reports: List[Dict[str, Any]] = []
        total_fees = 0
        total_weight = 0
        total_vbytes = 0

        script_summary: Dict[str, int] = {
            "p2wpkh": 0, "p2tr": 0, "p2sh": 0, "p2pkh": 0, "p2wsh": 0, "op_return": 0, "unknown": 0
        }

        for t_index, t in enumerate(txs_parsed):
            total_weight += t["weight"]

            if t_index == 0:
                rep = build_coinbase_tx_report(t)
                tx_reports.append(rep)
            else:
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

            for o in tx_reports[-1].get("vout", []):
                st = o.get("script_type", "unknown")
                if st in script_summary:
                    script_summary[st] += 1
                else:
                    script_summary["unknown"] += 1

        avg_fee_rate = (total_fees / total_vbytes) if total_vbytes > 0 else 0.0

        out_obj: Dict[str, Any] = {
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

        if not merkle_ok:
            err_obj = {"ok": False, "error": {"code": "INVALID_MERKLE_ROOT", "message": "Merkle root mismatch"}}
            write_out_json(block["block_hash"], err_obj)
            return 1

        write_out_json(block["block_hash"], out_obj)

    return 0

def main(argv: List[str]) -> int:
    if len(argv) != 4:
        print(json.dumps(error("INVALID_ARGS", "Usage: python -m chain_lens.analyze_block <blk.dat> <rev.dat> <xor.dat>")))
        return 1
    blk, rev, xor = argv[1], argv[2], argv[3]
    try:
        return analyze_block_files(blk, rev, xor)
    except Exception as e:
        print(json.dumps(error("BLOCK_PARSE_ERROR", str(e))))
        return 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))