import React from "react";

const SEV_DARK: Record<string, string> = {
  CRITICAL: "bg-red-500/15 text-red-400 border-red-500/35",
  HIGH: "bg-orange-500/15 text-orange-400 border-orange-500/35",
  MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/35",
  LOW: "bg-sky-500/15 text-sky-400 border-sky-500/35",
  INFO: "bg-slate-500/15 text-slate-300 border-slate-500/35",
  UNKNOWN: "bg-slate-600/15 text-slate-400 border-slate-600/35",
};

const SEV_LIGHT: Record<string, string> = {
  CRITICAL: "bg-red-50 text-red-700 border-red-200",
  HIGH: "bg-orange-50 text-orange-700 border-orange-200",
  MEDIUM: "bg-amber-50 text-amber-800 border-amber-200",
  LOW: "bg-sky-50 text-sky-700 border-sky-200",
  INFO: "bg-slate-100 text-slate-700 border-slate-300",
  UNKNOWN: "bg-slate-100 text-slate-600 border-slate-300",
};

export const SeverityBadge: React.FC<{ severity?: string | null; light?: boolean }> = ({ severity, light }) => {
  const key = (severity || "UNKNOWN").toUpperCase();
  const map = light ? SEV_LIGHT : SEV_DARK;
  const cls = map[key] || map.UNKNOWN;
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold tracking-wide border ${cls}`}
    >
      {key}
    </span>
  );
};

export const PriorityBadge: React.FC<{ priority?: string; light?: boolean }> = ({ priority = "Unknown", light }) => {
  const darkMap: Record<string, string> = {
    P0: "bg-rose-500/20 text-rose-300 border-rose-500/40",
    P1: "bg-orange-500/20 text-orange-300 border-orange-500/40",
    P2: "bg-cyan-500/20 text-cyan-300 border-cyan-500/40",
    P3: "bg-slate-500/20 text-slate-300 border-slate-500/40",
  };
  const lightMap: Record<string, string> = {
    P0: "bg-rose-50 text-rose-700 border-rose-200",
    P1: "bg-orange-50 text-orange-700 border-orange-200",
    P2: "bg-cyan-50 text-cyan-700 border-cyan-200",
    P3: "bg-slate-100 text-slate-700 border-slate-300",
  };
  const map = light ? lightMap : darkMap;
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-semibold border ${map[priority] || map.P3}`}
    >
      {priority}
    </span>
  );
};
