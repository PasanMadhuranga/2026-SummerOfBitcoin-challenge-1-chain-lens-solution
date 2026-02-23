from __future__ import annotations

from typing import Any, Dict, List, Optional

import json
import os
import tempfile
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from chain_lens.analyze_tx import analyze_fixture
from chain_lens.analyze_block import analyze_block_files

app = FastAPI(title="Chain Lens Web Visualizer", version="0.1.0")

# CORS for React dev server
# If your frontend runs on http://localhost:5173 (Vite default), allow it.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class Prevout(BaseModel):
    txid: str
    vout: int
    value_sats: int
    script_pubkey_hex: str


class AnalyzeRequest(BaseModel):
    network: str = Field(..., examples=["mainnet"])
    raw_tx: str
    prevouts: List[Prevout]


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {"ok": True, "service": "chain-lens-web", "status": "healthy"}


@app.post("/api/analyze/tx")
def analyze(req: AnalyzeRequest) -> Dict[str, Any]:
    # Convert Pydantic model to plain dict exactly as analyze_fixture expects
    fixture = req.model_dump()
    result = analyze_fixture(fixture)
    return result

@app.post("/api/analyze/block")
async def analyze_block(
    blk: UploadFile = File(...),
    rev: UploadFile = File(...),
    xor: UploadFile = File(...),
) -> Dict[str, Any]:
    # Basic filename sanity (optional, but helps catch wrong uploads)
    if not blk.filename.endswith(".dat"):
        raise HTTPException(status_code=400, detail="blk must be a .dat file")
    if not rev.filename.endswith(".dat"):
        raise HTTPException(status_code=400, detail="rev must be a .dat file")
    if not xor.filename.endswith(".dat"):
        raise HTTPException(status_code=400, detail="xor must be a .dat file")

    with tempfile.TemporaryDirectory(prefix="chainlens_") as tmp:
        tmp_path = Path(tmp)

        blk_path = tmp_path / "blk.dat"
        rev_path = tmp_path / "rev.dat"
        xor_path = tmp_path / "xor.dat"

        # Save uploads
        blk_path.write_bytes(await blk.read())
        rev_path.write_bytes(await rev.read())
        xor_path.write_bytes(await xor.read())

        out_dir = tmp_path / "out"
        out = analyze_block_files(str(blk_path), str(rev_path), str(xor_path), out_dir=str(out_dir))

        if not out.get("ok"):
            # analyze_block_files returns structured error dict
            return out

        # Your analyze_block_files writes exactly one report (it breaks after i==0)
        json_files = sorted(out_dir.glob("*.json"))

        if not json_files:
            raise HTTPException(status_code=500, detail="No block report JSON was produced")

        report = json.loads(json_files[0].read_text(encoding="utf-8"))
        return report