import { useState, useRef, useCallback } from "react";
import { createPortal } from "react-dom";
import { GLOSSARY } from "./txHelpers";

export default function Tooltip({ term, children }) {
  const [pos, setPos]  = useState(null);
  const triggerRef     = useRef(null);
  const tip            = GLOSSARY[term?.toLowerCase()];

  const show = useCallback(() => {
    if (!triggerRef.current) return;
    const r = triggerRef.current.getBoundingClientRect();
    const TIP_W = 240;
    let left = r.left + r.width / 2 - TIP_W / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - TIP_W - 8));
    setPos({ top: r.top + window.scrollY - 8, left });
  }, []);

  const hide = useCallback(() => setPos(null), []);

  if (!tip) return <span>{children}</span>;

  return (
    <span
      className="tooltip-wrap"
      ref={triggerRef}
      onMouseEnter={show} onMouseLeave={hide}
      onFocus={show}      onBlur={hide}
      tabIndex={0}
    >
      <span className="tooltip-trigger">{children}</span>
      {pos && createPortal(
        <span
          className="tooltip-box"
          role="tooltip"
          style={{
            position: "absolute",
            top:  pos.top,
            left: pos.left,
            transform: "translateY(-100%)",
            zIndex: 99999,
          }}
        >
          {tip}
        </span>,
        document.body
      )}
    </span>
  );
}
