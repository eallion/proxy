import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Check } from "@phosphor-icons/react";

export interface IconSelectOption<T extends string = string> {
  value: T;
  label: string;
  sublabel?: string;
  icon: ReactNode;
}

interface IconSelectProps<T extends string = string> {
  label: string;
  hideLabel?: boolean;
  value: T;
  options: ReadonlyArray<IconSelectOption<T>>;
  onValueChange: (nextValue: T) => void;
}

export function IconSelect<T extends string = string>({
  label,
  hideLabel = false,
  value,
  options,
  onValueChange,
}: IconSelectProps<T>) {
  const buttonId = useId();
  const listboxId = useId();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);

  const selectedOption = useMemo(
    () => options.find((o) => o.value === value) ?? options[0],
    [options, value],
  );

  // If multiple options share the same primary platform label, append sublabel inside the closed trigger too.
  const hasDuplicateLabel = useMemo(() => {
    if (!selectedOption) return false;
    return options.filter((o) => o.label === selectedOption.label).length > 1;
  }, [options, selectedOption]);

  useEffect(() => {
    if (!open) return;
    const idx = options.findIndex((o) => o.value === value);
    setActiveIndex(idx >= 0 ? idx : 0);

    function handleOutside(e: PointerEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener("pointerdown", handleOutside);
    return () => document.removeEventListener("pointerdown", handleOutside);
  }, [open, options, value]);

  function commitIndex(idx: number) {
    const opt = options[idx];
    if (opt) {
      onValueChange(opt.value);
    }
    setOpen(false);
  }

  function handleKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      if (options.length > 0) {
        setActiveIndex((prev) => (prev + 1) % options.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      if (options.length > 0) {
        setActiveIndex((prev) => (prev <= 0 ? options.length - 1 : prev - 1));
      }
      return;
    }
    if (e.key === "Escape" && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      return;
    }
    if (e.key === "Enter" || e.key === " ") {
      if (open && activeIndex >= 0 && activeIndex < options.length) {
        e.preventDefault();
        e.stopPropagation();
        commitIndex(activeIndex);
      }
    }
  }

  const activeDescendant =
    open && activeIndex >= 0 && activeIndex < options.length ? `${listboxId}-opt-${activeIndex}` : undefined;

  return (
    <div ref={containerRef} className="relative space-y-1.5">
      <label
        htmlFor={buttonId}
        className={hideLabel ? "visually-hidden" : "block text-sm font-medium text-kumo-default"}
      >
        {label}
      </label>

      <button
        id={buttonId}
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        aria-activedescendant={activeDescendant}
        onClick={() => setOpen((prev) => !prev)}
        onKeyDown={handleKeyDown}
        className="flex w-full items-center justify-between gap-2 rounded-md border border-kumo-line bg-kumo-base px-3 py-2 text-left text-xs text-kumo-default transition-colors hover:bg-kumo-elevated/40 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--color-kumo-brand,#f6821f)] cursor-pointer"
      >
        <span className="flex min-w-0 items-center gap-2">
          {selectedOption?.icon}
          <span className="truncate font-medium">{selectedOption?.label ?? "-"}</span>
          {hasDuplicateLabel && selectedOption?.sublabel && (
            <span className="truncate font-mono text-[11px] text-kumo-subtle">({selectedOption.sublabel})</span>
          )}
        </span>
        <svg
          width="14"
          height="14"
          viewBox="0 0 16 16"
          fill="none"
          aria-hidden="true"
          className={`shrink-0 text-kumo-subtle transition-transform ${open ? "rotate-180" : ""}`}
        >
          <path d="M4 6l4 4 4-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>

      {open && (
        <ul
          id={listboxId}
          role="listbox"
          aria-label={label}
          className="absolute left-0 right-0 z-50 mt-1 max-h-60 overflow-y-auto rounded-md border border-kumo-line bg-kumo-base p-1 shadow-lg"
        >
          {options.map((opt, idx) => {
            const isSelected = opt.value === selectedOption?.value;
            const isActive = idx === activeIndex;
            return (
              <li
                key={opt.value}
                id={`${listboxId}-opt-${idx}`}
                role="option"
                aria-selected={isSelected}
                onMouseDown={(e) => {
                  e.preventDefault();
                  commitIndex(idx);
                }}
                onMouseEnter={() => setActiveIndex(idx)}
                className={`flex items-center justify-between gap-2 rounded px-2.5 py-2 text-xs cursor-pointer ${
                  isActive ? "bg-kumo-elevated" : "hover:bg-kumo-elevated/70"
                }`}
              >
                <span className="flex min-w-0 items-center gap-2">
                  {opt.icon}
                  <span className="font-medium text-kumo-default truncate">{opt.label}</span>
                </span>
                <span className="flex shrink-0 items-center gap-1.5">
                  {opt.sublabel && <span className="font-mono text-[11px] text-kumo-subtle">{opt.sublabel}</span>}
                  {isSelected && <Check size={14} className="text-kumo-default" aria-hidden="true" />}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
