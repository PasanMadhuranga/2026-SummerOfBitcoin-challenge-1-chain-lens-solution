import sys
import json
import hashlib
from typing import Tuple, List, Dict, Any, Optional

###############################################################################
# Utilities
###############################################################################

def error(code: str, message: str) -> Dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": message}}

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def hash256(b: bytes) -> bytes:
    return sha256(sha256(b))

def rev_hex(b: bytes) -> str:
    return b[::-1].hex()

def read_file_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def hex_to_bytes(h: str) -> bytes:
    if h.startswith("0x") or h.startswith("0X"):
        raise ValueError("raw_tx must not have 0x prefix")
    return bytes.fromhex(h)

###############################################################################
# VarInt / parsing primitives
###############################################################################

class Cursor:
    def __init__(self, data: bytes):
        self.data = data
        self.i = 0

    def remaining(self) -> int:
        return len(self.data) - self.i

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.data):
            raise ValueError("Unexpected EOF")
        out = self.data[self.i:self.i+n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16le(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u32le(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64le(self) -> int:
        return int.from_bytes(self.take(8), "little")

def read_varint(cur: Cursor) -> Tuple[int, int]:
    """
    returns (value, size_bytes)
    """
    fb = cur.u8()
    if fb < 0xFD:
        return fb, 1
    if fb == 0xFD:
        return cur.u16le(), 3
    if fb == 0xFE:
        return cur.u32le(), 5
    return cur.u64le(), 9

def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xFD" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xFE" + n.to_bytes(4, "little")
    return b"\xFF" + n.to_bytes(8, "little")

###############################################################################
# Script opcodes (Bitcoin Core standard names)
###############################################################################

OPCODES: Dict[int, str] = {
    0x00: "OP_0",
    0x4c: "OP_PUSHDATA1",
    0x4d: "OP_PUSHDATA2",
    0x4e: "OP_PUSHDATA4",
    0x4f: "OP_1NEGATE",
    0x50: "OP_RESERVED",
    **{(0x50+i): f"OP_{i}" for i in range(1, 17)},  # OP_1..OP_16
    0x61: "OP_NOP",
    0x62: "OP_VER",
    0x63: "OP_IF",
    0x64: "OP_NOTIF",
    0x65: "OP_VERIF",
    0x66: "OP_VERNOTIF",
    0x67: "OP_ELSE",
    0x68: "OP_ENDIF",
    0x69: "OP_VERIFY",
    0x6a: "OP_RETURN",
    0x6b: "OP_TOALTSTACK",
    0x6c: "OP_FROMALTSTACK",
    0x6d: "OP_2DROP",
    0x6e: "OP_2DUP",
    0x6f: "OP_3DUP",
    0x70: "OP_2OVER",
    0x71: "OP_2ROT",
    0x72: "OP_2SWAP",
    0x73: "OP_IFDUP",
    0x74: "OP_DEPTH",
    0x75: "OP_DROP",
    0x76: "OP_DUP",
    0x77: "OP_NIP",
    0x78: "OP_OVER",
    0x79: "OP_PICK",
    0x7a: "OP_ROLL",
    0x7b: "OP_ROT",
    0x7c: "OP_SWAP",
    0x7d: "OP_TUCK",
    0x7e: "OP_CAT",
    0x7f: "OP_SUBSTR",
    0x80: "OP_LEFT",
    0x81: "OP_RIGHT",
    0x82: "OP_SIZE",
    0x83: "OP_INVERT",
    0x84: "OP_AND",
    0x85: "OP_OR",
    0x86: "OP_XOR",
    0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY",
    0x89: "OP_RESERVED1",
    0x8a: "OP_RESERVED2",
    0x8b: "OP_1ADD",
    0x8c: "OP_1SUB",
    0x8d: "OP_2MUL",
    0x8e: "OP_2DIV",
    0x8f: "OP_NEGATE",
    0x90: "OP_ABS",
    0x91: "OP_NOT",
    0x92: "OP_0NOTEQUAL",
    0x93: "OP_ADD",
    0x94: "OP_SUB",
    0x95: "OP_MUL",
    0x96: "OP_DIV",
    0x97: "OP_MOD",
    0x98: "OP_LSHIFT",
    0x99: "OP_RSHIFT",
    0x9a: "OP_BOOLAND",
    0x9b: "OP_BOOLOR",
    0x9c: "OP_NUMEQUAL",
    0x9d: "OP_NUMEQUALVERIFY",
    0x9e: "OP_NUMNOTEQUAL",
    0x9f: "OP_LESSTHAN",
    0xa0: "OP_GREATERTHAN",
    0xa1: "OP_LESSTHANOREQUAL",
    0xa2: "OP_GREATERTHANOREQUAL",
    0xa3: "OP_MIN",
    0xa4: "OP_MAX",
    0xa5: "OP_WITHIN",
    0xa6: "OP_RIPEMD160",
    0xa7: "OP_SHA1",
    0xa8: "OP_SHA256",
    0xa9: "OP_HASH160",
    0xaa: "OP_HASH256",
    0xab: "OP_CODESEPARATOR",
    0xac: "OP_CHECKSIG",
    0xad: "OP_CHECKSIGVERIFY",
    0xae: "OP_CHECKMULTISIG",
    0xaf: "OP_CHECKMULTISIGVERIFY",
    0xb0: "OP_NOP1",
    0xb1: "OP_CHECKLOCKTIMEVERIFY",
    0xb2: "OP_CHECKSEQUENCEVERIFY",
    0xb3: "OP_NOP4",
    0xb4: "OP_NOP5",
    0xb5: "OP_NOP6",
    0xb6: "OP_NOP7",
    0xb7: "OP_NOP8",
    0xb8: "OP_NOP9",
    0xb9: "OP_NOP10",
}

def disassemble_script(script: bytes) -> str:
    if len(script) == 0:
        return ""
    out: List[str] = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4b:
            ln = op
            if i + ln > n:
                out.append("OP_UNKNOWN_0x%02x" % op)
                break
            data = script[i:i+ln]
            i += ln
            out.append(f"OP_PUSHBYTES_{ln}")
            out.append(data.hex())
            continue
        if op == 0x4c:  # PUSHDATA1
            if i + 1 > n:
                out.append("OP_PUSHDATA1")
                break
            ln = script[i]
            i += 1
            data = script[i:i+ln]
            i += ln
            out.append("OP_PUSHDATA1")
            out.append(data.hex())
            continue
        if op == 0x4d:  # PUSHDATA2
            if i + 2 > n:
                out.append("OP_PUSHDATA2")
                break
            ln = int.from_bytes(script[i:i+2], "little")
            i += 2
            data = script[i:i+ln]
            i += ln
            out.append("OP_PUSHDATA2")
            out.append(data.hex())
            continue
        if op == 0x4e:  # PUSHDATA4
            if i + 4 > n:
                out.append("OP_PUSHDATA4")
                break
            ln = int.from_bytes(script[i:i+4], "little")
            i += 4
            data = script[i:i+ln]
            i += ln
            out.append("OP_PUSHDATA4")
            out.append(data.hex())
            continue

        name = OPCODES.get(op)
        if name is None:
            name = "OP_UNKNOWN_0x%02x" % op
        out.append(name)
    return " ".join(out)

###############################################################################
# Base58Check + Bech32 / Bech32m for addresses
###############################################################################

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    res = ""
    while n > 0:
        n, r = divmod(n, 58)
        res = B58_ALPHABET[r] + res
    pad = 0
    for c in b:
        if c == 0:
            pad += 1
        else:
            break
    return ("1" * pad) + res

def base58check(prefix: bytes, payload: bytes) -> str:
    data = prefix + payload
    chk = hash256(data)[:4]
    return b58encode(data + chk)

# Bech32 helpers (BIP173 + BIP350)
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def bech32_polymod(values: List[int]) -> int:
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= GEN[i]
    return chk

def bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def bech32_create_checksum(hrp: str, data: List[int], spec: str) -> List[int]:
    const = 1 if spec == "bech32" else 0x2bc830a3  # bech32m
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5*(5-i)) & 31 for i in range(6)]

def bech32_encode(hrp: str, data: List[int], spec: str) -> str:
    combined = data + bech32_create_checksum(hrp, data, spec)
    return hrp + "1" + "".join([BECH32_CHARSET[d] for d in combined])

def convertbits(data: bytes, frombits: int, tobits: int, pad: bool=True) -> Optional[List[int]]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    for b in data:
        if b < 0 or (b >> frombits):
            return None
        acc = (acc << frombits) | b
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    else:
        if bits >= frombits:
            return None
        if ((acc << (tobits - bits)) & maxv):
            return None
    return ret

def segwit_addr(hrp: str, witver: int, witprog: bytes) -> str:
    spec = "bech32" if witver == 0 else "bech32m"
    data5 = [witver] + (convertbits(witprog, 8, 5, True) or [])
    return bech32_encode(hrp, data5, spec)

###############################################################################
# Script classification (outputs + address derivation)
###############################################################################

def classify_spk(script: bytes) -> Tuple[str, Optional[str], Dict[str, Any]]:
    """
    returns (script_type, address, extra_fields)
    """
    extra: Dict[str, Any] = {}

    # P2PKH: OP_DUP OP_HASH160 PUSH20 <h160> OP_EQUALVERIFY OP_CHECKSIG
    if (len(script) == 25 and script[0] == 0x76 and script[1] == 0xa9 and script[2] == 0x14
        and script[23] == 0x88 and script[24] == 0xac):
        h160 = script[3:23]
        addr = base58check(b"\x00", h160)  # mainnet p2pkh
        return "p2pkh", addr, extra

    # P2SH: OP_HASH160 PUSH20 <h160> OP_EQUAL
    if len(script) == 23 and script[0] == 0xa9 and script[1] == 0x14 and script[22] == 0x87:
        h160 = script[2:22]
        addr = base58check(b"\x05", h160)  # mainnet p2sh
        return "p2sh", addr, extra

    # P2WPKH / P2WSH: OP_0 PUSH20 or OP_0 PUSH32
    if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
        prog = script[2:22]
        addr = segwit_addr("bc", 0, prog)
        return "p2wpkh", addr, extra

    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:
        prog = script[2:34]
        addr = segwit_addr("bc", 0, prog)
        return "p2wsh", addr, extra

    # P2TR: OP_1 PUSH32
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20:
        prog = script[2:34]
        addr = segwit_addr("bc", 1, prog)
        return "p2tr", addr, extra

    # OP_RETURN
    if len(script) >= 1 and script[0] == 0x6a:
        script_type = "op_return"
        payload_hex = extract_op_return_payload_hex(script)
        extra["op_return_data_hex"] = payload_hex
        extra["op_return_data_utf8"] = try_utf8(bytes.fromhex(payload_hex)) if payload_hex != "" else ""
        if extra["op_return_data_utf8"] == "":
            # empty payload should be empty string, not null
            extra["op_return_data_utf8"] = ""
        proto = "unknown"
        if payload_hex.startswith("6f6d6e69"):
            proto = "omni"
        elif payload_hex.startswith("0109f91102"):
            proto = "opentimestamps"
        extra["op_return_protocol"] = proto
        return script_type, None, extra

    return "unknown", None, extra

def try_utf8(b: bytes) -> Optional[str]:
    try:
        return b.decode("utf-8")
    except Exception:
        return None

def extract_op_return_payload_hex(script: bytes) -> str:
    # concatenate all pushed data items after OP_RETURN
    if len(script) == 0 or script[0] != 0x6a:
        return ""
    i = 1
    n = len(script)
    chunks: List[bytes] = []
    while i < n:
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4b:
            ln = op
            if i + ln > n:
                break
            chunks.append(script[i:i+ln])
            i += ln
        elif op == 0x4c:
            if i + 1 > n:
                break
            ln = script[i]
            i += 1
            if i + ln > n:
                break
            chunks.append(script[i:i+ln])
            i += ln
        elif op == 0x4d:
            if i + 2 > n:
                break
            ln = int.from_bytes(script[i:i+2], "little")
            i += 2
            if i + ln > n:
                break
            chunks.append(script[i:i+ln])
            i += ln
        elif op == 0x4e:
            if i + 4 > n:
                break
            ln = int.from_bytes(script[i:i+4], "little")
            i += 4
            if i + ln > n:
                break
            chunks.append(script[i:i+ln])
            i += ln
        else:
            # ignore non-push opcodes for payload concatenation
            continue
    return b"".join(chunks).hex()

###############################################################################
# Transaction parsing
###############################################################################

def parse_tx(raw: bytes) -> Dict[str, Any]:
    cur = Cursor(raw)

    version = cur.u32le()

    segwit = False
    marker_flag_bytes = b""
    # Check segwit marker/flag
    if cur.remaining() >= 2:
        peek1 = cur.data[cur.i]
        peek2 = cur.data[cur.i + 1]
        if peek1 == 0x00 and peek2 == 0x01:
            segwit = True
            marker_flag_bytes = cur.take(2)

    vin_cnt, _ = read_varint(cur)
    vin = []
    inputs_for_stripped = []

    for _ in range(vin_cnt):
        prev_txid_le = cur.take(32)
        prev_vout = cur.u32le()
        script_len, _ = read_varint(cur)
        script_sig = cur.take(script_len)
        sequence = cur.u32le()
        vin.append({
            "prev_txid_le": prev_txid_le,
            "txid": rev_hex(prev_txid_le),
            "vout": prev_vout,
            "script_sig": script_sig,
            "sequence": sequence,
            "witness": [],
        })

    vout_cnt, _ = read_varint(cur)
    vout = []
    for n in range(vout_cnt):
        value = cur.u64le()
        spk_len, _ = read_varint(cur)
        spk = cur.take(spk_len)
        vout.append({
            "n": n,
            "value_sats": value,
            "script_pubkey": spk
        })

    witness_bytes = 0
    if segwit:
        for inp in vin:
            item_cnt, _ = read_varint(cur)
            items = []
            witness_bytes += len(encode_varint(item_cnt))
            for _ in range(item_cnt):
                ln, ln_sz = read_varint(cur)
                witness_bytes += ln_sz
                item = cur.take(ln)
                witness_bytes += ln
                items.append(item.hex())
            inp["witness"] = items

    locktime = cur.u32le()

    if cur.remaining() != 0:
        raise ValueError("Trailing bytes after transaction")

    # Rebuild stripped serialization for txid
    stripped = build_stripped_tx_bytes(version, vin, vout, locktime)
    txid = rev_hex(hash256(stripped))

    wtxid = None
    if segwit:
        wtxid = rev_hex(hash256(raw))

    # size/weight/vbytes
    total_bytes = len(raw)
    non_witness_bytes = len(stripped)
    # non_witness_bytes above excludes marker+flag (by definition of stripped)
    # For segwit_savings, we define non_witness_bytes_savings as total - witness_bytes
    non_witness_bytes_savings = total_bytes - witness_bytes
    if not segwit:
        weight = total_bytes * 4
    else:
        weight = non_witness_bytes * 4 + witness_bytes
    vbytes = (weight + 3) // 4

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
        "non_witness_bytes_stripped": non_witness_bytes,
        "non_witness_bytes_savings": non_witness_bytes_savings,
        "total_bytes": total_bytes,
        "raw": raw,
        "stripped": stripped,
        "marker_flag_bytes": marker_flag_bytes,
    }

def build_stripped_tx_bytes(version: int, vin: List[Dict[str, Any]], vout: List[Dict[str, Any]], locktime: int) -> bytes:
    b = bytearray()
    b += version.to_bytes(4, "little")
    b += encode_varint(len(vin))
    for inp in vin:
        b += inp["prev_txid_le"]
        b += inp["vout"].to_bytes(4, "little")
        ss = inp["script_sig"]
        b += encode_varint(len(ss))
        b += ss
        b += inp["sequence"].to_bytes(4, "little")
    b += encode_varint(len(vout))
    for outp in vout:
        b += outp["value_sats"].to_bytes(8, "little")
        spk = outp["script_pubkey"]
        b += encode_varint(len(spk))
        b += spk
    b += locktime.to_bytes(4, "little")
    return bytes(b)

###############################################################################
# Accounting, timelocks, RBF, warnings, input classification
###############################################################################

def is_rbf(vin: List[Dict[str, Any]]) -> bool:
    # BIP125 signaling: any input sequence < 0xFFFFFFFE
    for inp in vin:
        if inp["sequence"] < 0xFFFFFFFE:
            return True
    return False

def locktime_type_value(locktime: int) -> Tuple[str, int]:
    if locktime == 0:
        return "none", 0
    if locktime < 500_000_000:
        return "block_height", locktime
    return "unix_timestamp", locktime

def relative_timelock(sequence: int) -> Dict[str, Any]:
    DISABLE = 1 << 31
    TYPE = 1 << 22
    MASK = 0xFFFF
    if sequence & DISABLE:
        return {"enabled": False}
    val = sequence & MASK
    if sequence & TYPE:
        return {"enabled": True, "type": "time", "value": val * 512}
    return {"enabled": True, "type": "blocks", "value": val}

def classify_input_spend(prev_spk: bytes, script_sig: bytes, witness: List[str]) -> Tuple[str, Optional[str], Optional[str]]:
    """
    returns (input_script_type, address_from_prevout, witness_script_asm_if_needed)
    """
    prev_type, prev_addr, _ = classify_spk(prev_spk)
    wscript_asm = None

    if prev_type == "p2pkh":
        return "p2pkh", prev_addr, None

    if prev_type == "p2wpkh":
        return "p2wpkh", prev_addr, None

    if prev_type == "p2wsh":
        # last witness item is witnessScript
        if len(witness) >= 1:
            try:
                ws = bytes.fromhex(witness[-1])
                wscript_asm = disassemble_script(ws)
            except Exception:
                wscript_asm = ""
        return "p2wsh", prev_addr, wscript_asm

    if prev_type == "p2tr":
        # keypath: 1 item (64-byte schnorr sig typically)
        if len(witness) == 1:
            return "p2tr_keypath", prev_addr, None
        # scriptpath: control block last item, starts with c0/c1 (as challenge mentions)
        if len(witness) >= 2:
            try:
                cb = bytes.fromhex(witness[-1])
                if len(cb) > 0 and cb[0] in (0xC0, 0xC1):
                    return "p2tr_scriptpath", prev_addr, None
            except Exception:
                pass
        return "unknown", prev_addr, None

    if prev_type == "p2sh":
        # detect nested segwit by redeemScript in scriptSig (usually single push)
        # We do a minimal parse of pushes; last pushed item often redeemScript.
        redeem = extract_last_push(script_sig)
        if redeem is not None:
            # v0 program 20 or 32
            if len(redeem) == 22 and redeem[0] == 0x00 and redeem[1] == 0x14:
                return "p2sh-p2wpkh", prev_addr, None
            if len(redeem) == 34 and redeem[0] == 0x00 and redeem[1] == 0x20:
                # p2sh-p2wsh: disassemble last witness as witnessScript
                if len(witness) >= 1:
                    try:
                        ws = bytes.fromhex(witness[-1])
                        wscript_asm = disassemble_script(ws)
                    except Exception:
                        wscript_asm = ""
                return "p2sh-p2wsh", prev_addr, wscript_asm

        return "unknown", prev_addr, None

    if prev_type == "op_return":
        return "unknown", None, None

    return "unknown", prev_addr, None

def extract_last_push(script: bytes) -> Optional[bytes]:
    # returns last pushed data item in script if parsable
    i = 0
    n = len(script)
    last = None
    while i < n:
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4b:
            ln = op
            if i + ln > n:
                return last
            last = script[i:i+ln]
            i += ln
        elif op == 0x4c:
            if i + 1 > n:
                return last
            ln = script[i]
            i += 1
            if i + ln > n:
                return last
            last = script[i:i+ln]
            i += ln
        elif op == 0x4d:
            if i + 2 > n:
                return last
            ln = int.from_bytes(script[i:i+2], "little")
            i += 2
            if i + ln > n:
                return last
            last = script[i:i+ln]
            i += ln
        elif op == 0x4e:
            if i + 4 > n:
                return last
            ln = int.from_bytes(script[i:i+4], "little")
            i += 4
            if i + ln > n:
                return last
            last = script[i:i+ln]
            i += ln
        else:
            # opcode, no push
            continue
    return last

def compute_segwit_savings(segwit: bool, witness_bytes: int, non_witness_bytes_savings: int, total_bytes: int) -> Optional[Dict[str, Any]]:
    if not segwit:
        return None
    weight_actual = non_witness_bytes_savings * 4 + witness_bytes
    weight_if_legacy = total_bytes * 4
    savings = weight_if_legacy - weight_actual
    pct = (savings / weight_if_legacy * 100.0) if weight_if_legacy > 0 else 0.0
    return {
        "witness_bytes": witness_bytes,
        "non_witness_bytes": non_witness_bytes_savings,
        "total_bytes": total_bytes,
        "weight_actual": weight_actual,
        "weight_if_legacy": weight_if_legacy,
        "savings_pct": round(pct, 2),
    }

def analyze_fixture(fixture: Dict[str, Any]) -> Dict[str, Any]:
    if "network" not in fixture or "raw_tx" not in fixture or "prevouts" not in fixture:
        return error("INVALID_FIXTURE", "Fixture must include: network, raw_tx, prevouts")

    if fixture["network"] != "mainnet":
        return error("UNSUPPORTED_NETWORK", "Only mainnet is supported in Week 1 evaluation")

    try:
        raw = hex_to_bytes(fixture["raw_tx"])
    except Exception as e:
        return error("INVALID_HEX", f"raw_tx is not valid hex: {e}")

    try:
        tx = parse_tx(raw)
    except Exception as e:
        return error("INVALID_TX", str(e))

    # Build prevouts map
    prevouts_list = fixture["prevouts"]
    if not isinstance(prevouts_list, list):
        return error("INVALID_FIXTURE", "prevouts must be an array")

    prev_map: Dict[Tuple[str, int], Dict[str, Any]] = {}
    for p in prevouts_list:
        if not all(k in p for k in ("txid", "vout", "value_sats", "script_pubkey_hex")):
            return error("INVALID_FIXTURE", "Each prevout needs txid, vout, value_sats, script_pubkey_hex")
        key = (p["txid"], int(p["vout"]))
        if key in prev_map:
            return error("INCONSISTENT_PREVOUTS", f"Duplicated prevout entry for {p['txid']}:{p['vout']}")
        try:
            spk = bytes.fromhex(p["script_pubkey_hex"])
        except Exception:
            return error("INVALID_FIXTURE", "prevout.script_pubkey_hex is not valid hex")
        prev_map[key] = {
            "value_sats": int(p["value_sats"]),
            "script_pubkey": spk,
            "script_pubkey_hex": p["script_pubkey_hex"],
        }

    # Match prevouts to inputs
    used_keys = set()
    total_in = 0
    vin_out = []
    for inp in tx["vin"]:
        key = (inp["txid"], inp["vout"])
        if key not in prev_map:
            return error("MISSING_PREVOUT", f"Missing prevout for input outpoint {inp['txid']}:{inp['vout']}")
        if key in used_keys:
            return error("INCONSISTENT_PREVOUTS", f"Duplicated input outpoint {inp['txid']}:{inp['vout']}")
        used_keys.add(key)
        prev = prev_map[key]
        total_in += prev["value_sats"]

        script_sig_hex = inp["script_sig"].hex()
        script_sig_asm = disassemble_script(inp["script_sig"])

        in_type, in_addr, wscript_asm = classify_input_spend(prev["script_pubkey"], inp["script_sig"], inp["witness"])

        vin_entry: Dict[str, Any] = {
            "txid": inp["txid"],
            "vout": inp["vout"],
            "sequence": inp["sequence"],
            "script_sig_hex": script_sig_hex,
            "script_asm": script_sig_asm,
            "witness": inp["witness"] if tx["segwit"] else [],
            "script_type": in_type,
            "address": in_addr,
            "prevout": {
                "value_sats": prev["value_sats"],
                "script_pubkey_hex": prev["script_pubkey_hex"],
            },
            "relative_timelock": relative_timelock(inp["sequence"]),
        }

        if wscript_asm is not None and (in_type in ("p2wsh", "p2sh-p2wsh")):
            vin_entry["witness_script_asm"] = wscript_asm

        vin_out.append(vin_entry)

    # Extra prevouts that do not correspond to inputs
    if len(prev_map) != len(used_keys):
        return error("INCONSISTENT_PREVOUTS", "Fixture contains prevouts that do not match any input")

    # Outputs
    total_out = 0
    vout_out = []
    unknown_output = False
    dust = False

    for outp in tx["vout"]:
        spk = outp["script_pubkey"]
        spk_hex = spk.hex()
        asm = disassemble_script(spk)
        stype, addr, extra = classify_spk(spk)
        total_out += outp["value_sats"]

        if stype == "unknown":
            unknown_output = True
        if stype != "op_return" and outp["value_sats"] < 546:
            dust = True

        entry: Dict[str, Any] = {
            "n": outp["n"],
            "value_sats": outp["value_sats"],
            "script_pubkey_hex": spk_hex,
            "script_asm": asm,
            "script_type": stype,
            "address": addr,
        }
        entry.update(extra)
        vout_out.append(entry)

    fee = total_in - total_out
    if fee < 0:
        return error("INVALID_ACCOUNTING", "total_output_sats exceeds total_input_sats")

    fee_rate = fee / tx["vbytes"] if tx["vbytes"] > 0 else 0.0

    rbf = is_rbf(tx["vin"])
    lt_type, lt_val = locktime_type_value(tx["locktime"])

    segwit_savings = compute_segwit_savings(
        tx["segwit"],
        tx["witness_bytes"],
        tx["non_witness_bytes_savings"],
        tx["total_bytes"],
    )

    # Warnings
    warnings = []
    if fee > 1_000_000 or fee_rate > 200:
        warnings.append({"code": "HIGH_FEE"})
    if dust:
        warnings.append({"code": "DUST_OUTPUT"})
    if unknown_output:
        warnings.append({"code": "UNKNOWN_OUTPUT_SCRIPT"})
    if rbf:
        warnings.append({"code": "RBF_SIGNALING"})

    report: Dict[str, Any] = {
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
        "total_input_sats": total_in,
        "total_output_sats": total_out,
        "fee_sats": fee,
        "fee_rate_sat_vb": round(fee_rate, 2),
        "rbf_signaling": rbf,
        "locktime_type": lt_type,
        "locktime_value": lt_val,
        "segwit_savings": segwit_savings,
        "vin": vin_out,
        "vout": vout_out,
        "warnings": warnings,
    }

    return report

###############################################################################
# Main
###############################################################################

def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print(json.dumps(error("INVALID_ARGS", "Usage: python -m chain_lens.analyze_tx <fixture.json>")))
        return 1

    fixture_path = argv[1]
    try:
        fixture = json.loads(read_file_text(fixture_path))
    except Exception as e:
        print(json.dumps(error("INVALID_FIXTURE", f"Cannot read fixture JSON: {e}")))
        return 1

    out = analyze_fixture(fixture)
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out.get("ok") else 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))