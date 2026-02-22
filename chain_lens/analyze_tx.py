"""
Entry point for single-transaction analysis from a JSON fixture file.

Usage:
    python -m chain_lens.analyze_tx <fixture.json>

Fixture format:
    {
        "network": "mainnet",
        "raw_tx": "<hex>",
        "prevouts": [
            {"txid": "...", "vout": 0, "value_sats": 12345, "script_pubkey_hex": "..."},
            ...
        ]
    }

Prints a JSON report to stdout.
"""

import json
import sys
from typing import Any, Dict, List, Optional, Tuple

from .primitives import error, read_file_text
from .transaction import build_tx_report, parse_tx


def _hex_to_bytes(hex_str: str) -> bytes:
    if hex_str.startswith(("0x", "0X")):
        raise ValueError("raw_tx must not have a 0x prefix")
    return bytes.fromhex(hex_str)


def _parse_prevouts(
    prevouts_list: Any,
) -> Tuple[Dict[Tuple[str, int], Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Validate and index the prevouts list from the fixture.
    Returns (prev_map, error_dict_or_None).
    """
    if not isinstance(prevouts_list, list):
        return {}, error("INVALID_FIXTURE", "prevouts must be an array")

    prev_map: Dict[Tuple[str, int], Dict[str, Any]] = {}
    required_keys = {"txid", "vout", "value_sats", "script_pubkey_hex"}

    for p in prevouts_list:
        if not required_keys.issubset(p):
            return {}, error("INVALID_FIXTURE", "Each prevout needs: txid, vout, value_sats, script_pubkey_hex")

        key = (p["txid"], int(p["vout"]))
        if key in prev_map:
            return {}, error("INCONSISTENT_PREVOUTS", f"Duplicate prevout: {p['txid']}:{p['vout']}")

        try:
            spk = bytes.fromhex(p["script_pubkey_hex"])
        except Exception:
            return {}, error("INVALID_FIXTURE", "prevout.script_pubkey_hex is not valid hex")

        prev_map[key] = {
            "value_sats": int(p["value_sats"]),
            "script_pubkey": spk,
            "script_pubkey_hex": p["script_pubkey_hex"],
        }

    return prev_map, None


def _match_prevouts_to_inputs(
    tx: Dict[str, Any],
    prev_map: Dict[Tuple[str, int], Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Build an ordered list of prevouts aligned with tx["vin"].
    Returns (ordered_prevouts, error_dict_or_None).
    """
    used_keys: set = set()
    ordered: List[Dict[str, Any]] = []

    for inp in tx["vin"]:
        key = (inp["txid"], inp["vout"])
        if key not in prev_map:
            return [], error("MISSING_PREVOUT", f"Missing prevout for {inp['txid']}:{inp['vout']}")
        if key in used_keys:
            return [], error("INCONSISTENT_PREVOUTS", f"Duplicate input outpoint {inp['txid']}:{inp['vout']}")
        used_keys.add(key)
        ordered.append(prev_map[key])

    if len(prev_map) != len(used_keys):
        return [], error("INCONSISTENT_PREVOUTS", "Fixture contains prevouts with no matching input")

    return ordered, None


def analyze_fixture(fixture: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a fixture dict and return a full transaction analysis report."""
    required = {"network", "raw_tx", "prevouts"}
    if not required.issubset(fixture):
        return error("INVALID_FIXTURE", f"Fixture must include: {', '.join(sorted(required))}")

    if fixture["network"] != "mainnet":
        return error("UNSUPPORTED_NETWORK", "Only mainnet is supported")

    try:
        raw = _hex_to_bytes(fixture["raw_tx"])
    except Exception as e:
        return error("INVALID_HEX", f"raw_tx is not valid hex: {e}")

    try:
        tx = parse_tx(raw)
    except Exception as e:
        return error("INVALID_TX", str(e))

    prev_map, err = _parse_prevouts(fixture["prevouts"])
    if err:
        return err

    prevouts, err = _match_prevouts_to_inputs(tx, prev_map)
    if err:
        return err

    try:
        return build_tx_report(tx, prevouts, is_coinbase=False)
    except Exception as e:
        return error("INVALID_ACCOUNTING", str(e))


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print(json.dumps(error(
            "INVALID_ARGS",
            "Usage: python -m chain_lens.analyze_tx <fixture.json>",
        )))
        return 1

    try:
        fixture = json.loads(read_file_text(argv[1]))
    except Exception as e:
        print(json.dumps(error("INVALID_FIXTURE", f"Cannot read fixture JSON: {e}")))
        return 1

    report = analyze_fixture(fixture)
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
