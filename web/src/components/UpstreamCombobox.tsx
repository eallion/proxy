import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Badge } from "@cloudflare/kumo";
import { Check, X } from "@phosphor-icons/react";
import { ProxyKindIcon, ServiceIcon } from "./ServiceIcon";
import type { DomainKind } from "../lib/api";
import {
  BUILTIN_UPSTREAMS,
  KIND_BADGE_LABEL,
  buildCustomProtocolSuggestions,
  filterBuiltinUpstreams,
  type BuiltinUpstreamOption,
  type CustomProtocolSuggestion,
} from "../lib/upstreams";

interface UpstreamComboboxProps {
  label: string;
  value: string;
  kind: DomainKind;
  error?: string;
  placeholder?: string;
  onChangeValue: (nextUrl: string) => void;
  onSelectBuiltin: (option: BuiltinUpstreamOption) => void;
  onBlurNormalize: () => void;
}

type DropdownEntry =
  | { type: "builtin"; key: string; option: BuiltinUpstreamOption }
  | { type: "custom"; key: string; suggestion: CustomProtocolSuggestion };

export function UpstreamCombobox({
  label,
  value,
  kind,
  error,
  placeholder,
  onChangeValue,
  onSelectBuiltin,
  onBlurNormalize,
}: UpstreamComboboxProps) {
  const inputId = useId();
  const listboxId = useId();
  const errorId = useId();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const [open, setOpen] = useState(false);
  const [browseAll, setBrowseAll] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);

  const entries: DropdownEntry[] = useMemo(() => {
    const matchedBuiltins = browseAll
      ? [...BUILTIN_UPSTREAMS].sort((a, b) => (a.kind === kind ? 0 : 1) - (b.kind === kind ? 0 : 1))
      : filterBuiltinUpstreams(value, kind);

    const out: DropdownEntry[] = matchedBuiltins.map((option) => ({
      type: "builtin",
      key: `builtin-${option.id}`,
      option,
    }));

    if (!browseAll && value.trim() !== "") {
      const customList = buildCustomProtocolSuggestions(value, matchedBuiltins.length === 0);
      for (const suggestion of customList) {
        out.push({
          type: "custom",
          key: `custom-${suggestion.protocol}-${suggestion.url}`,
          suggestion,
        });
      }
    }

    return out;
  }, [value, kind, browseAll]);

  useEffect(() => {
    if (!open) {
      setActiveIndex(-1);
      return;
    }
    setActiveIndex(entries.length > 0 ? 0 : -1);
  }, [open, entries.length, value]);

  useEffect(() => {
    if (!open) return;
    function handleOutsidePointerDown(e: PointerEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
        setBrowseAll(false);
      }
    }
    document.addEventListener("pointerdown", handleOutsidePointerDown);
    return () => document.removeEventListener("pointerdown", handleOutsidePointerDown);
  }, [open]);

  function commitEntry(entry: DropdownEntry) {
    if (entry.type === "builtin") {
      onSelectBuiltin(entry.option);
    } else {
      onChangeValue(entry.suggestion.url);
    }
    setOpen(false);
    setBrowseAll(false);
  }

  function handleKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      if (entries.length > 0) {
        setActiveIndex((prev) => (prev + 1) % entries.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      if (entries.length > 0) {
        setActiveIndex((prev) => (prev <= 0 ? entries.length - 1 : prev - 1));
      }
      return;
    }
    if (e.key === "Escape" && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      setBrowseAll(false);
      return;
    }
    if (e.key === "Enter" && open && activeIndex >= 0 && activeIndex < entries.length) {
      e.preventDefault();
      e.stopPropagation();
      commitEntry(entries[activeIndex]);
    }
  }

  const activeDescendant =
    open && activeIndex >= 0 && activeIndex < entries.length ? `${listboxId}-opt-${activeIndex}` : undefined;

  return (
    <div ref={containerRef} className="relative space-y-1.5">
      <label htmlFor={inputId} className="block text-sm font-medium text-kumo-default">
        {label}
      </label>

      <div className="relative flex items-center">
        <input
          ref={inputRef}
          id={inputId}
          type="text"
          role="combobox"
          aria-expanded={open}
          aria-controls={listboxId}
          aria-autocomplete="list"
          aria-activedescendant={activeDescendant}
          aria-invalid={error ? "true" : undefined}
          aria-describedby={error ? errorId : undefined}
          value={value}
          onFocus={() => setOpen(true)}
          onChange={(e) => {
            setBrowseAll(false);
            setOpen(true);
            onChangeValue(e.target.value);
          }}
          onBlur={() => {
            setOpen(false);
            setBrowseAll(false);
            onBlurNormalize();
          }}
          onKeyDown={handleKeyDown}
          placeholder={placeholder}
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck={false}
          className={`w-full rounded-md border bg-kumo-base px-3 py-2 pr-28 font-mono text-xs text-kumo-default focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--color-kumo-brand,#f6821f)] ${
            error ? "border-red-500" : "border-kumo-line"
          }`}
        />

        <div className="absolute right-1.5 flex items-center gap-1">
          {value !== "" && (
            <button
              type="button"
              tabIndex={-1}
              aria-label="清空上游地址并显示全部"
              title="清空并选择"
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => {
                onChangeValue("");
                setBrowseAll(true);
                setOpen(true);
                inputRef.current?.focus();
              }}
              className="rounded p-1 text-kumo-subtle hover:bg-kumo-elevated hover:text-kumo-default cursor-pointer"
            >
              <X size={13} aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            tabIndex={-1}
            aria-label={open && browseAll ? "收起支持列表" : "查看全部内置上游列表"}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => {
              if (open && browseAll) {
                setOpen(false);
                setBrowseAll(false);
              } else {
                setBrowseAll(true);
                setOpen(true);
                inputRef.current?.focus();
              }
            }}
            className="rounded border border-kumo-line bg-kumo-elevated px-2 py-0.5 text-[11px] font-medium text-kumo-default hover:opacity-85 cursor-pointer"
          >
            {open && browseAll ? "收起" : `全部 (${BUILTIN_UPSTREAMS.length})`}
          </button>
        </div>
      </div>

      {error && (
        <p id={errorId} className="text-xs text-red-500">
          {error}
        </p>
      )}

      {open && (
        <ul
          id={listboxId}
          role="listbox"
          aria-label="支持的代理上游目标"
          className="absolute left-0 right-0 z-50 mt-1 max-h-60 overflow-y-auto rounded-md border border-kumo-line bg-kumo-base p-1 shadow-lg"
        >
          {entries.length === 0 ? (
            <li className="px-3 py-2 text-xs text-kumo-subtle">
              未匹配到内置服务，请直接输入完整地址（如 <code className="font-mono">https://registry.example.org</code>）
            </li>
          ) : (
            entries.map((entry, idx) => {
              const isActive = idx === activeIndex;
              if (entry.type === "builtin") {
                const { option } = entry;
                const isSelected = value.trim().toLowerCase() === option.upstream.toLowerCase();
                return (
                  <li
                    key={entry.key}
                    id={`${listboxId}-opt-${idx}`}
                    role="option"
                    aria-selected={isSelected}
                    onMouseDown={(e) => {
                      e.preventDefault();
                      commitEntry(entry);
                    }}
                    onMouseEnter={() => setActiveIndex(idx)}
                    className={`flex items-center justify-between gap-2 rounded px-2.5 py-2 text-xs cursor-pointer ${
                      isActive ? "bg-kumo-elevated" : "hover:bg-kumo-elevated/70"
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <ServiceIcon id={option.id} upstream={option.upstream} kind={option.kind} size={14} />
                        <span className="font-medium text-kumo-default truncate">{option.label}</span>
                        <Badge variant="outline" className="shrink-0 text-[10px] inline-flex items-center gap-1">
                          <ProxyKindIcon kind={option.kind} size={11} />
                          <span>{KIND_BADGE_LABEL[option.kind]}</span>
                        </Badge>
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-kumo-subtle truncate">{option.upstream}</div>
                    </div>
                    {isSelected && <Check size={14} className="shrink-0 text-kumo-default" aria-hidden="true" />}
                  </li>
                );
              }

              const { suggestion } = entry;
              return (
                <li
                  key={entry.key}
                  id={`${listboxId}-opt-${idx}`}
                  role="option"
                  aria-selected={value.trim().toLowerCase() === suggestion.url.toLowerCase()}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    commitEntry(entry);
                  }}
                  onMouseEnter={() => setActiveIndex(idx)}
                  className={`flex items-center justify-between gap-2 rounded border-t border-kumo-line/60 px-2.5 py-2 text-xs cursor-pointer ${
                    isActive ? "bg-kumo-elevated" : "hover:bg-kumo-elevated/70"
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <Badge variant="primary" className="shrink-0 text-[10px]">
                        {suggestion.protocol.toUpperCase()}
                      </Badge>
                      <span className="font-mono text-kumo-default truncate">{suggestion.url}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-kumo-subtle truncate">{suggestion.description}</div>
                  </div>
                </li>
              );
            })
          )}
        </ul>
      )}
    </div>
  );
}
