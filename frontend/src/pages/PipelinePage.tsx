import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { SeverityBadge } from "../components/Badges";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { ScanResult } from "../types";
import { KpiCard } from "./OverviewPage";

export function PipelinePage({ scan, tokens }: { scan: ScanResult; tokens: ThemeTokens }) {
  const [query, setQuery] = useState("");
  const [selectedIdx, setSelectedIdx] = useState<number>(0);

  const findings = scan.pipeline?.findings ?? [];
  const totals = scan.view.pipeline;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return findings;
    return findings.filter(
      (pf) =>
        (pf.rule_id || "").toLowerCase().includes(q) ||
        (pf.title || "").toLowerCase().includes(q) ||
        (pf.file || "").toLowerCase().includes(q) ||
        (pf.ecosystem || "").toLowerCase().includes(q)
    );
  }, [findings, query]);

  const active = filtered[selectedIdx] || filtered[0] || null;
  const { isLight, glassCard, glassInput, textPrimary, textSecondary, textMuted } = tokens;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className="shrink-0 grid grid-cols-2 md:grid-cols-4 gap-3">
        <KpiCard label="Files Analysed" value={totals.files_analysed} accent={textPrimary} tokens={tokens} />
        <KpiCard
          label="Pipeline Findings"
          value={scan.view.counts.pipeline}
          accent={isLight ? "text-sky-600" : "text-sky-400"}
          tokens={tokens}
        />
        <KpiCard
          label="Critical / High"
          value={totals.critical_high}
          accent={isLight ? "text-red-600" : "text-red-400"}
          tokens={tokens}
        />
        <KpiCard
          label="Container Assets"
          value={totals.container_assets}
          accent={isLight ? "text-emerald-600" : "text-emerald-400"}
          tokens={tokens}
        />
      </div>

      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left List */}
        <div className={`lg:col-span-5 flex flex-col overflow-hidden ${glassCard}`}>
          <div className={`p-3 border-b shrink-0 ${isLight ? "border-slate-900/10" : "border-white/10"}`}>
            <div className="relative">
              <Search className={`w-3.5 h-3.5 absolute left-3 top-2.5 ${textMuted}`} />
              <input
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setSelectedIdx(0);
                }}
                placeholder="Filter CI/CD & container rules..."
                className={`w-full pl-9 pr-3 py-1.5 ${glassInput}`}
              />
            </div>
          </div>
          <div
            className={`flex-1 min-h-0 overflow-y-auto no-scrollbar ${
              isLight ? "divide-y divide-slate-900/[0.07]" : "divide-y divide-white/[0.06]"
            }`}
          >
            {filtered.length === 0 ? (
              <div className={`p-6 text-center text-xs ${textMuted}`}>
                {findings.length ? "No pipeline findings match this filter." : "No CI/CD pipeline or container findings recorded."}
              </div>
            ) : (
              filtered.map((pf, idx) => {
                const isSel = active === pf;
                return (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => setSelectedIdx(idx)}
                    className={`w-full text-left px-4 py-3 text-xs space-y-1 transition-colors ${
                      isSel
                        ? isLight
                          ? "bg-slate-900/10"
                          : "bg-white/10"
                        : isLight
                        ? "hover:bg-slate-900/[0.04]"
                        : "hover:bg-white/[0.04]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={`font-medium truncate ${textPrimary}`}>
                        {pf.rule_id} · {pf.title}
                      </span>
                      <SeverityBadge severity={pf.severity} light={isLight} />
                    </div>
                    <div className={`text-[11px] font-mono truncate ${textMuted}`}>
                      {humanize(pf.ecosystem)} · {pf.file}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Detail Panel */}
        <div className={`lg:col-span-7 p-5 flex flex-col overflow-y-auto no-scrollbar ${glassCard}`}>
          {!active ? (
            <div className={`flex-1 flex items-center justify-center text-xs ${textMuted}`}>
              Select a pipeline or container finding to inspect details.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className={`text-[11px] font-mono uppercase tracking-wider ${textMuted}`}>
                    {active.rule_id}
                  </div>
                  <h3 className={`text-base font-semibold mt-0.5 ${textPrimary}`}>{active.title}</h3>
                </div>
                <SeverityBadge severity={active.severity} light={isLight} />
              </div>

              <div
                className={`grid grid-cols-2 gap-3 p-3 rounded-lg border text-xs ${
                  isLight ? "bg-slate-900/[0.02] border-slate-900/10" : "bg-white/[0.02] border-white/10"
                }`}
              >
                <div>
                  <div className={`text-[11px] ${textMuted}`}>File</div>
                  <div className={`font-mono mt-0.5 truncate ${textPrimary}`}>
                    {active.file || "N/A"}
                    {active.line ? `:${active.line}` : ""}
                  </div>
                </div>
                <div>
                  <div className={`text-[11px] ${textMuted}`}>Platform / Ecosystem</div>
                  <div className={`mt-0.5 ${textSecondary}`}>{humanize(active.ecosystem)}</div>
                </div>
              </div>

              <div>
                <div className={`text-xs font-semibold mb-1.5 ${textSecondary}`}>Finding Details</div>
                <p className={`text-xs leading-relaxed ${textSecondary}`}>
                  {active.why || "No additional detail recorded."}
                </p>
                {active.remediation && (
                  <p className={`text-xs leading-relaxed mt-2 ${textSecondary}`}>Recommended: {active.remediation}</p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
