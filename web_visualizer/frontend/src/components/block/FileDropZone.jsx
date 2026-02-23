import { useRef, useState } from "react";

export default function FileDropZone({ label, hint, accept, file, onFile, icon }) {
  const inputRef  = useRef(null);
  const [dragging, setDragging] = useState(false);

  function handleDrop(e) {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files[0];
    if (f) onFile(f);
  }

  function handleChange(e) {
    const f = e.target.files[0];
    if (f) onFile(f);
  }

  return (
    <div
      className={[
        "file-zone",
        dragging ? "file-zone--drag"   : "",
        file     ? "file-zone--filled" : "",
      ].filter(Boolean).join(" ")}
      onClick={() => inputRef.current?.click()}
      onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
    >
      <input
        ref={inputRef}
        type="file"
        accept={accept}
        className="file-zone-input"
        onChange={handleChange}
      />

      <div className="file-zone-inner">
        <span className="file-zone-icon">{file ? "✓" : icon}</span>
        <div className="file-zone-text">
          {file ? (
            <>
              <p className="file-zone-name">{file.name}</p>
              <p className="file-zone-size">{(file.size / 1024).toFixed(1)} KB</p>
            </>
          ) : (
            <>
              <p className="file-zone-label">{label}</p>
              <p className="file-zone-hint">{hint}</p>
            </>
          )}
        </div>
      </div>

      {file && (
        <button
          className="file-zone-clear"
          onClick={(e) => { e.stopPropagation(); onFile(null); }}
          title="Remove file"
          aria-label={`Remove ${file.name}`}
        >
          ×
        </button>
      )}
    </div>
  );
}
