"""
Low-level parsing primitives: byte cursor, varint encoding/decoding,
hashing, and miscellaneous I/O helpers.
"""

import hashlib
import os
from typing import Any, Dict, Tuple


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    """Double-SHA256, as used throughout Bitcoin."""
    return sha256(sha256(data))


def rev_hex(data: bytes) -> str:
    """Reverse bytes and return as hex string (for displaying txids/hashes)."""
    return data[::-1].hex()


# ---------------------------------------------------------------------------
# Byte cursor
# ---------------------------------------------------------------------------

class Cursor:
    """Sequential reader over a byte buffer."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.i = 0

    def remaining(self) -> int:
        return len(self.data) - self.i

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.data):
            raise ValueError(f"Unexpected EOF: need {n} bytes, only {self.remaining()} remain")
        chunk = self.data[self.i : self.i + n]
        self.i += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16le(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u32le(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64le(self) -> int:
        return int.from_bytes(self.take(8), "little")


# ---------------------------------------------------------------------------
# Bitcoin varint (used in transactions and standard serialization)
# ---------------------------------------------------------------------------

def read_varint(cur: Cursor) -> Tuple[int, int]:
    """
    Read a Bitcoin-standard varint.
    Returns (value, byte_length).
    """
    first = cur.u8()
    if first < 0xFD:
        return first, 1
    if first == 0xFD:
        return cur.u16le(), 3
    if first == 0xFE:
        return cur.u32le(), 5
    return cur.u64le(), 9


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


# ---------------------------------------------------------------------------
# Bitcoin Core CVarInt (used in undo/UTXO set compression)
# ---------------------------------------------------------------------------

def read_core_varint(cur: Cursor) -> int:
    """
    Bitcoin Core's base-128 CVarInt with continuation bits.
    Used in rev*.dat undo records and chainstate.
    """
    n = 0
    while True:
        byte = cur.u8()
        n = (n << 7) | (byte & 0x7F)
        if byte & 0x80:
            n += 1
        else:
            return n


# ---------------------------------------------------------------------------
# File I/O helpers
# ---------------------------------------------------------------------------

def read_file_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def read_file_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


# ---------------------------------------------------------------------------
# Structured error response (shared across all analysis modules)
# ---------------------------------------------------------------------------

def error(code: str, message: str) -> Dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": message}}
