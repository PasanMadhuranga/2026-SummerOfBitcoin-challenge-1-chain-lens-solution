import FileDropZone from "./FileDropZone";

export default function BlockFileUploader({
  blkFile, revFile, xorFile,
  onBlk,   onRev,   onXor,
}) {
  return (
    <div className="blk-zones-wrap">

      {/* ── blk*.dat — required ── */}
      <div className="blk-zone-row">
        <div className="blk-zone-meta">
          <span className="blk-file-tag blk-file-tag--required">Required</span>
          <p className="blk-zone-desc">
            Raw block data. Contains the full serialized block with all transactions.
          </p>
        </div>
        <FileDropZone
          label="blk*.dat"
          hint="Drop here or click to browse"
          accept=".dat"
          file={blkFile}
          onFile={onBlk}
          icon="📦"
        />
      </div>

      <div className="blk-zone-divider" />

      {/* ── rev*.dat — required ── */}
      <div className="blk-zone-row">
        <div className="blk-zone-meta">
          <span className="blk-file-tag blk-file-tag--required">Required</span>
          <p className="blk-zone-desc">
            Undo data for the block. Used for validation and reorg support.
          </p>
        </div>
        <FileDropZone
          label="rev*.dat"
          hint="Drop here or click to browse"
          accept=".dat"
          file={revFile}
          onFile={onRev}
          icon="↩"
        />
      </div>

      <div className="blk-zone-divider" />

      {/* ── xor.dat — required ── */}
      <div className="blk-zone-row">
        <div className="blk-zone-meta">
          <span className="blk-file-tag blk-file-tag--required">Required</span>
          <p className="blk-zone-desc">
            XOR obfuscation key used by Bitcoin Core ≥ 28.0 to mask block data on disk.
          </p>
        </div>
        <FileDropZone
          label="xor.dat"
          hint="Drop here or click to browse"
          accept=".dat"
          file={xorFile}
          onFile={onXor}
          icon="🔑"
        />
      </div>

    </div>
  );
}
