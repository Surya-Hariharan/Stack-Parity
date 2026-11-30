export type Theme = "dark" | "light";

export function humanize(val?: string | null, fallback = "N/A"): string {
  if (!val) return fallback;
  return val
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}

export function getThemeTokens(isLight: boolean) {
  return {
    isLight,
    glassCard: isLight
      ? "bg-white/65 backdrop-blur-xl border border-slate-900/10 rounded-xl shadow-sm"
      : "bg-slate-900/50 backdrop-blur-xl border border-white/10 rounded-xl",
    glassInput: isLight
      ? "bg-white/80 backdrop-blur-md border border-slate-900/10 rounded-lg text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none focus:border-blue-500"
      : "bg-slate-950/60 backdrop-blur-md border border-white/10 rounded-lg text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-blue-400/60",
    textPrimary: isLight ? "text-slate-900" : "text-white",
    textSecondary: isLight ? "text-slate-600" : "text-slate-300",
    textMuted: isLight ? "text-slate-500" : "text-slate-400",
    rowHover: isLight ? "hover:bg-slate-900/[0.04]" : "hover:bg-white/[0.04]",
    tableHead: isLight
      ? "bg-slate-900/[0.03] text-slate-600 border-b border-slate-900/10"
      : "bg-white/[0.03] text-slate-400 border-b border-white/10",
    rowDivider: isLight ? "divide-y divide-slate-900/[0.07]" : "divide-y divide-white/[0.06]",
  };
}

export type ThemeTokens = ReturnType<typeof getThemeTokens>;
