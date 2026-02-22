"""
Bitcoin script: opcode table, disassembly, address encoding (Base58Check,
Bech32/Bech32m), and scriptPubKey / scriptSig classification.
"""

from typing import Any, Dict, List, Optional, Tuple

from .primitives import hash256


# ---------------------------------------------------------------------------
# Opcode table
# ---------------------------------------------------------------------------

OPCODES: Dict[int, str] = {
    0x00: "OP_0",
    0x4C: "OP_PUSHDATA1",
    0x4D: "OP_PUSHDATA2",
    0x4E: "OP_PUSHDATA4",
    0x4F: "OP_1NEGATE",
    0x50: "OP_RESERVED",
    **{(0x50 + i): f"OP_{i}" for i in range(1, 17)},  # OP_1 .. OP_16
    0x61: "OP_NOP",
    0x62: "OP_VER",
    0x63: "OP_IF",
    0x64: "OP_NOTIF",
    0x65: "OP_VERIF",
    0x66: "OP_VERNOTIF",
    0x67: "OP_ELSE",
    0x68: "OP_ENDIF",
    0x69: "OP_VERIFY",
    0x6A: "OP_RETURN",
    0x6B: "OP_TOALTSTACK",
    0x6C: "OP_FROMALTSTACK",
    0x6D: "OP_2DROP",
    0x6E: "OP_2DUP",
    0x6F: "OP_3DUP",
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
    0x7A: "OP_ROLL",
    0x7B: "OP_ROT",
    0x7C: "OP_SWAP",
    0x7D: "OP_TUCK",
    0x7E: "OP_CAT",
    0x7F: "OP_SUBSTR",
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
    0x8A: "OP_RESERVED2",
    0x8B: "OP_1ADD",
    0x8C: "OP_1SUB",
    0x8D: "OP_2MUL",
    0x8E: "OP_2DIV",
    0x8F: "OP_NEGATE",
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
    0x9A: "OP_BOOLAND",
    0x9B: "OP_BOOLOR",
    0x9C: "OP_NUMEQUAL",
    0x9D: "OP_NUMEQUALVERIFY",
    0x9E: "OP_NUMNOTEQUAL",
    0x9F: "OP_LESSTHAN",
    0xA0: "OP_GREATERTHAN",
    0xA1: "OP_LESSTHANOREQUAL",
    0xA2: "OP_GREATERTHANOREQUAL",
    0xA3: "OP_MIN",
    0xA4: "OP_MAX",
    0xA5: "OP_WITHIN",
    0xA6: "OP_RIPEMD160",
    0xA7: "OP_SHA1",
    0xA8: "OP_SHA256",
    0xA9: "OP_HASH160",
    0xAA: "OP_HASH256",
    0xAB: "OP_CODESEPARATOR",
    0xAC: "OP_CHECKSIG",
    0xAD: "OP_CHECKSIGVERIFY",
    0xAE: "OP_CHECKMULTISIG",
    0xAF: "OP_CHECKMULTISIGVERIFY",
    0xB0: "OP_NOP1",
    0xB1: "OP_CHECKLOCKTIMEVERIFY",
    0xB2: "OP_CHECKSEQUENCEVERIFY",
    0xB3: "OP_NOP4",
    0xB4: "OP_NOP5",
    0xB5: "OP_NOP6",
    0xB6: "OP_NOP7",
    0xB7: "OP_NOP8",
    0xB8: "OP_NOP9",
    0xB9: "OP_NOP10",
}


# ---------------------------------------------------------------------------
# Script disassembly
# ---------------------------------------------------------------------------

def disassemble_script(script: bytes) -> str:
    """Return a human-readable ASM string for a script."""
    if not script:
        return ""

    parts: List[str] = []
    i = 0
    n = len(script)

    while i < n:
        op = script[i]
        i += 1

        # Direct data push (1–75 bytes)
        if 0x01 <= op <= 0x4B:
            data, i = _read_push_data(script, i, n, op)
            parts.append(f"OP_PUSHBYTES_{op}")
            if data is not None:
                parts.append(data.hex())
            continue

        # PUSHDATA1 / PUSHDATA2 / PUSHDATA4
        if op in (0x4C, 0x4D, 0x4E):
            size_bytes = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            name = OPCODES[op]
            parts.append(name)
            if i + size_bytes > n:
                break
            ln = int.from_bytes(script[i : i + size_bytes], "little")
            i += size_bytes
            if i + ln <= n:
                parts.append(script[i : i + ln].hex())
                i += ln
            continue

        parts.append(OPCODES.get(op, f"OP_UNKNOWN_0x{op:02x}"))

    return " ".join(parts)


def _read_push_data(script: bytes, i: int, n: int, length: int) -> Tuple[Optional[bytes], int]:
    if i + length > n:
        return None, i
    return script[i : i + length], i + length


# ---------------------------------------------------------------------------
# Address encoding: Base58Check
# ---------------------------------------------------------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    result = ""
    while n > 0:
        n, remainder = divmod(n, 58)
        result = _B58_ALPHABET[remainder] + result
    leading_zeros = sum(1 for b in data if b == 0)
    return "1" * leading_zeros + result


def base58check(version_prefix: bytes, payload: bytes) -> str:
    raw = version_prefix + payload
    checksum = hash256(raw)[:4]
    return _b58encode(raw + checksum)


# ---------------------------------------------------------------------------
# Address encoding: Bech32 / Bech32m (BIP173 + BIP350)
# ---------------------------------------------------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3
_BECH32_POLYMOD_GENERATORS = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]


def _bech32_polymod(values: List[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i, gen in enumerate(_BECH32_POLYMOD_GENERATORS):
            if (top >> i) & 1:
                chk ^= gen
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_checksum(hrp: str, data: List[int], spec: str) -> List[int]:
    const = 1 if spec == "bech32" else _BECH32M_CONST
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0] * 6) ^ const
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def _bech32_encode(hrp: str, data: List[int], spec: str) -> str:
    payload = data + _bech32_checksum(hrp, data, spec)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in payload)


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> Optional[List[int]]:
    acc, bits, result = 0, 0, []
    maxv = (1 << tobits) - 1
    for byte in data:
        if byte >> frombits:
            return None
        acc = (acc << frombits) | byte
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            result.append((acc >> bits) & maxv)
    if pad:
        if bits:
            result.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return result


def segwit_address(hrp: str, witness_version: int, witness_program: bytes) -> str:
    spec = "bech32" if witness_version == 0 else "bech32m"
    data5 = [witness_version] + (_convertbits(witness_program, 8, 5) or [])
    return _bech32_encode(hrp, data5, spec)


# ---------------------------------------------------------------------------
# Script push data helpers
# ---------------------------------------------------------------------------

def _read_script_push(script: bytes, i: int) -> Tuple[Optional[bytes], int]:
    """
    Read one push item from `script` starting at index `i`.
    Returns (data, new_index), or (None, i) if the opcode is not a push.
    """
    n = len(script)
    if i >= n:
        return None, i

    op = script[i]
    i += 1

    if 0x01 <= op <= 0x4B:
        end = i + op
        return (script[i:end] if end <= n else None), min(end, n)

    if op == 0x4C:
        if i >= n:
            return None, i
        ln = script[i]; i += 1
        end = i + ln
        return (script[i:end] if end <= n else None), min(end, n)

    if op == 0x4D:
        if i + 2 > n:
            return None, i
        ln = int.from_bytes(script[i : i + 2], "little"); i += 2
        end = i + ln
        return (script[i:end] if end <= n else None), min(end, n)

    if op == 0x4E:
        if i + 4 > n:
            return None, i
        ln = int.from_bytes(script[i : i + 4], "little"); i += 4
        end = i + ln
        return (script[i:end] if end <= n else None), min(end, n)

    return None, i  # not a push opcode


def extract_last_push(script: bytes) -> Optional[bytes]:
    """Return the last pushed data item in a script, or None."""
    i, last = 0, None
    while i < len(script):
        data, new_i = _read_script_push(script, i)
        if new_i == i:
            # Non-push opcode — advance one byte
            i += 1
            continue
        if data is not None:
            last = data
        i = new_i
    return last


def extract_op_return_payload_hex(script: bytes) -> str:
    """Concatenate all pushed data items after OP_RETURN (0x6A)."""
    if not script or script[0] != 0x6A:
        return ""
    chunks: List[bytes] = []
    i = 1
    while i < len(script):
        data, new_i = _read_script_push(script, i)
        if new_i == i:
            i += 1  # skip non-push opcode
            continue
        if data is not None:
            chunks.append(data)
        i = new_i
    return b"".join(chunks).hex()


def _try_utf8(data: bytes) -> Optional[str]:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


# ---------------------------------------------------------------------------
# scriptPubKey classification
# ---------------------------------------------------------------------------

def classify_spk(script: bytes) -> Tuple[str, Optional[str], Dict[str, Any]]:
    """
    Classify a scriptPubKey.
    Returns (script_type, address_or_None, extra_fields_dict).
    """
    extra: Dict[str, Any] = {}

    # P2PKH  OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    if (len(script) == 25
            and script[0] == 0x76 and script[1] == 0xA9 and script[2] == 0x14
            and script[23] == 0x88 and script[24] == 0xAC):
        return "p2pkh", base58check(b"\x00", script[3:23]), extra

    # P2SH  OP_HASH160 <20> OP_EQUAL
    if len(script) == 23 and script[0] == 0xA9 and script[1] == 0x14 and script[22] == 0x87:
        return "p2sh", base58check(b"\x05", script[2:22]), extra

    # P2WPKH  OP_0 <20>
    if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "p2wpkh", segwit_address("bc", 0, script[2:22]), extra

    # P2WSH  OP_0 <32>
    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "p2wsh", segwit_address("bc", 0, script[2:34]), extra

    # P2TR  OP_1 <32>
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "p2tr", segwit_address("bc", 1, script[2:34]), extra

    # OP_RETURN
    if script and script[0] == 0x6A:
        payload_hex = extract_op_return_payload_hex(script)
        extra["op_return_data_hex"] = payload_hex
        extra["op_return_data_utf8"] = (
            _try_utf8(bytes.fromhex(payload_hex)) if payload_hex else ""
        )
        extra["op_return_protocol"] = _detect_op_return_protocol(payload_hex)
        return "op_return", None, extra

    return "unknown", None, extra


def _detect_op_return_protocol(payload_hex: str) -> str:
    if payload_hex.startswith("6f6d6e69"):
        return "omni"
    if payload_hex.startswith("0109f91102"):
        return "opentimestamps"
    return "unknown"


# ---------------------------------------------------------------------------
# Input spend classification
# ---------------------------------------------------------------------------

def classify_input_spend(
    prev_spk: bytes,
    script_sig: bytes,
    witness: List[str],
) -> Tuple[str, Optional[str], Optional[str]]:
    """
    Classify how an input is spending its prevout.
    Returns (spend_type, address, witness_script_asm_or_None).
    """
    prev_type, prev_addr, _ = classify_spk(prev_spk)

    if prev_type in ("p2pkh", "p2wpkh"):
        return prev_type, prev_addr, None

    if prev_type == "p2wsh":
        wscript_asm = _decode_witness_script(witness)
        return "p2wsh", prev_addr, wscript_asm

    if prev_type == "p2tr":
        return _classify_taproot_spend(witness, prev_addr)

    if prev_type == "p2sh":
        return _classify_p2sh_spend(script_sig, witness, prev_addr)

    if prev_type == "op_return":
        return "unknown", None, None

    return "unknown", prev_addr, None


def _decode_witness_script(witness: List[str]) -> Optional[str]:
    if not witness:
        return None
    try:
        return disassemble_script(bytes.fromhex(witness[-1]))
    except Exception:
        return ""


def _classify_taproot_spend(
    witness: List[str], prev_addr: Optional[str]
) -> Tuple[str, Optional[str], None]:
    if len(witness) == 1:
        return "p2tr_keypath", prev_addr, None
    if len(witness) >= 2:
        try:
            control_block = bytes.fromhex(witness[-1])
            if control_block and control_block[0] in (0xC0, 0xC1):
                return "p2tr_scriptpath", prev_addr, None
        except Exception:
            pass
    return "unknown", prev_addr, None


def _classify_p2sh_spend(
    script_sig: bytes,
    witness: List[str],
    prev_addr: Optional[str],
) -> Tuple[str, Optional[str], Optional[str]]:
    redeem = extract_last_push(script_sig)
    if redeem is None:
        return "unknown", prev_addr, None

    # P2SH-P2WPKH: redeemScript = OP_0 <20>
    if len(redeem) == 22 and redeem[0] == 0x00 and redeem[1] == 0x14:
        return "p2sh-p2wpkh", prev_addr, None

    # P2SH-P2WSH: redeemScript = OP_0 <32>
    if len(redeem) == 34 and redeem[0] == 0x00 and redeem[1] == 0x20:
        wscript_asm = _decode_witness_script(witness)
        return "p2sh-p2wsh", prev_addr, wscript_asm

    return "unknown", prev_addr, None
