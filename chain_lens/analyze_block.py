"""
Entry point for Bitcoin block file analysis (blk*.dat + rev*.dat).

Usage:
    python -m chain_lens.analyze_block <blk.dat> <rev.dat> <xor.dat>

Writes one JSON report per block into ./out/<block_hash>.json.
Only structured error output is printed to stdout (on failure).
"""

import json
import sys
from typing import Any, Dict, List

from .primitives import error
from .block import analyze_block_files


def main(argv: List[str]) -> int:
    if len(argv) < 4:
        print(json.dumps(error(
            "INVALID_ARGS",
            "Usage: python -m chain_lens.analyze_block <blk.dat> <rev.dat> <xor.dat>",
        )))
        return 1

    blk_path, rev_path, xor_path = argv[1], argv[2], argv[3]
    result = analyze_block_files(blk_path, rev_path, xor_path)

    if not result.get("ok"):
        print(json.dumps(result, ensure_ascii=False))
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
