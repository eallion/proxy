import { useEffect, useId, useRef, useState } from "react";
import { Button } from "@cloudflare/kumo";
import { Check, Copy } from "@phosphor-icons/react";

interface CopyableCodeProps {
  label: string;
  code: string;
  multiline?: boolean;
}

function legacyCopyText(text: string): boolean {
  const field = Object.assign(document.createElement("textarea"), { value: text });
  field.setAttribute("readonly", "");
  field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
  document.body.append(field);
  field.select();
  try {
    return document.execCommand("copy");
  } finally {
    field.remove();
  }
}

export function CopyableCode({ label, code, multiline = false }: CopyableCodeProps) {
  const codeId = useId();
  const [statusMessage, setStatusMessage] = useState("");
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);
  const lastAnnouncementRef = useRef("");

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  async function handleCopy() {
    if (!code.trim()) return;
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }

    let ok = false;
    try {
      await navigator.clipboard.writeText(code);
      ok = true;
    } catch {
      ok = legacyCopyText(code);
    }

    let message = ok ? "已复制" : "复制失败";
    if (message === lastAnnouncementRef.current) {
      message += "\u00A0";
    }
    lastAnnouncementRef.current = message;

    setCopied(ok);
    setStatusMessage("");
    requestAnimationFrame(() => setStatusMessage(message));

    timerRef.current = window.setTimeout(() => {
      setCopied(false);
      setStatusMessage("");
    }, 2000);
  }

  return (
    <div className="rounded-md border border-kumo-line bg-kumo-elevated">
      <div className="flex items-center justify-between gap-3 border-b border-kumo-line px-3 py-2">
        <span className="text-xs font-medium text-kumo-subtle">{label}</span>
        <div className="relative flex items-center gap-2">
          <span
            role="status"
            className="copy-feedback-tip text-xs text-kumo-subtle"
            data-visible={statusMessage !== ""}
          >
            {statusMessage}
          </span>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            aria-label={`复制 ${label}`}
            onClick={handleCopy}
            className="min-h-7 min-w-7"
          >
            {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
            <span>{copied ? "已复制" : "复制"}</span>
          </Button>
        </div>
      </div>
      <pre
        id={codeId}
        tabIndex={0}
        className={
          multiline
            ? "max-h-96 overflow-auto p-3 font-mono text-xs leading-relaxed text-kumo-default"
            : "overflow-x-auto p-3 font-mono text-xs text-kumo-default"
        }
      >
        <code>{code}</code>
      </pre>
    </div>
  );
}
