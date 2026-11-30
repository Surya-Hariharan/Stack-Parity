import { useEffect, useRef, useState } from "react";
import { ChevronDown } from "lucide-react";
import type { ThemeTokens } from "./themeTokens";

export interface SelectOption {
  value: string;
  label: string;
  sublabel?: string;
}

export function GlassSelect({
  value,
  options,
  onChange,
  placeholder = "Select...",
  tokens,
  className = "",
}: {
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
  placeholder?: string;
  tokens: ThemeTokens;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const selected = options.find((o) => o.value === value);
  const { isLight, textPrimary, textMuted } = tokens;

  return (
    <div ref={rootRef} className={`relative ${className}`}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs border backdrop-blur-md transition-colors ${
          isLight
            ? "bg-white/75 border-slate-900/12 text-slate-900 hover:bg-white/90"
            : "bg-slate-950/65 border-white/12 text-slate-100 hover:bg-slate-900/80"
        }`}
      >
        <span className="truncate font-medium">{selected ? selected.label : placeholder}</span>
        <ChevronDown className={`w-3.5 h-3.5 shrink-0 transition-transform ${open ? "rotate-180" : ""} ${textMuted}`} />
      </button>

      {open && (
        <div
          className={`no-scrollbar absolute left-0 right-0 mt-1.5 max-h-64 overflow-y-auto rounded-xl border backdrop-blur-2xl shadow-2xl z-[100] p-1 ${
            isLight
              ? "bg-white/90 border-slate-900/12"
              : "bg-slate-950/90 border-white/12"
          }`}
        >
          {options.length === 0 ? (
            <div className={`px-3 py-2 text-xs ${textMuted}`}>No options available</div>
          ) : (
            options.map((opt) => {
              const isSelected = opt.value === value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => {
                    onChange(opt.value);
                    setOpen(false);
                  }}
                  className={`w-full text-left px-2.5 py-2 rounded-lg text-xs transition-colors flex items-center justify-between gap-2 ${
                    isSelected
                      ? isLight
                        ? "bg-slate-900/10 text-slate-900 font-medium"
                        : "bg-white/12 text-white font-medium"
                      : isLight
                      ? "text-slate-700 hover:bg-slate-900/[0.05]"
                      : "text-slate-300 hover:bg-white/[0.06]"
                  }`}
                >
                  <span className={`truncate ${isSelected ? textPrimary : ""}`}>{opt.label}</span>
                  {opt.sublabel && (
                    <span className={`text-[10px] font-mono shrink-0 ${textMuted}`}>{opt.sublabel}</span>
                  )}
                </button>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}
