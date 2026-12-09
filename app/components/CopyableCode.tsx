"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

import { Button } from "./ui";
import "./copyable-code.css";

export function CopyableCode({ label, code, copyLabel = "Copy" }: { label: string; code: string; copyLabel?: string }) {
  const [feedback, setFeedback] = useState<{ code: string; copied: boolean } | null>(null);
  const status = feedback?.code === code ? feedback.copied : null;

  async function copy() {
    try {
      await navigator.clipboard.writeText(code);
      setFeedback({ code, copied: true });
    } catch {
      setFeedback({ code, copied: false });
    }
  }

  return <div className="copyable-code">
    <div className="copyable-code__header">
      <span>{label}</span>
      <Button type="button" icon={status === true ? <Check size={15} /> : <Copy size={15} />} onClick={() => void copy()}>{copyLabel}</Button>
    </div>
    <pre aria-label={label}><code>{code}</code></pre>
    {status !== null && <p className="copyable-code__status" role="status">{status ? "Copied to clipboard." : "Couldn’t access the clipboard. Select and copy the text above."}</p>}
  </div>;
}
