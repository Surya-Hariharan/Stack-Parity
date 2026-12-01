import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { SeverityBadge } from "../components/Badges";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { ScanResult } from "../types";

export function NonCvePage({ scan, tokens }: { scan: ScanResult; tokens: ThemeTokens }) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("ALL");
  const [limit, setLimit] = useState(150);
  const [selectedUid, setSelectedUid] = useState<string | null>(null);

  const { findings: items, by_category: categories } = scan.view.non_cve;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter(
      (x) =>
        (category === "ALL" || x.category === category) &&
        (!q || [x.title, x.file, x.category_label, x.rule_id, x.package].some((v) => v?.toLowerCase().includes(q)))
    );
  }, [items, query, category]);

  const active = useMemo(
    () => filtered.find((x) => x.uid === selectedUid) || filtered[0] || null,
    [filtered, selectedUid]
  );

  const { isLight, glassCard, glassInput, textPrimary, textSecondary, textMuted } = tokens;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className="shrink-0 flex flex-wrap gap-2 text-[11px]">
        {[{ category: "ALL", label: "All", count: items.length }, ...categories].map((c) => (
          <button
            key={c.category}
            type="button"
            aria-pressed={category === c.category}
            onClick={() => setCategory(c.category)}
            className={`px-3 py-1.5 ${glassCard} ${category === c.category ? `font-semibold ${textPrimary}` : textMuted}`}
          >
            {c.label} · {c.count}
          </button>
        ))}
      </div>

      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left List */}
        <div className={`lg:col-span-5 flex flex-col overflow-hidden ${glassCard}`}>
          <div className={`p-3 border-b shrink-0 ${isLight ? "border-slate-900/10" : "border-white/10"}`}>
            <div className="relative">
              <Search className={`w-3.5 h-3.5 absolute left-3 top-2.5 ${textMuted}`} />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter Non-CVE findings..."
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
                {items.length ? "No finding matches these filters." : "No engine reported a non-CVE finding."}
              </div>
            ) : (
              filtered.slice(0, limit).map((item) => {
                const isSel = active?.uid === item.uid;
                return (
                  <button
                    key={item.uid}
                    type="button"
                    onClick={() => setSelectedUid(item.uid)}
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
                      <span className={`font-medium truncate ${textPrimary}`}>{item.title}</span>
                      <SeverityBadge severity={item.severity} light={isLight} />
                    </div>
                    <div className={`text-[11px] font-mono truncate ${textMuted}`}>
                      {item.category_label} · {item.file || item.package || "repository"}
                    </div>
                  </button>
                );
              })
            )}
            {filtered.length > limit && (
              <button type="button" className="p-3 text-xs underline" onClick={() => setLimit(limit + 150)}>
                Show more ({filtered.length - limit} remaining)
              </button>
            )}
          </div>
        </div>

        {/* Right Detail Panel */}
        <div className={`lg:col-span-7 p-5 flex flex-col overflow-y-auto no-scrollbar ${glassCard}`}>
          {!active ? (
            <div className={`flex-1 flex items-center justify-center text-xs ${textMuted}`}>
              Select a finding to inspect details.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className={`text-[11px] font-medium uppercase tracking-wider ${textMuted}`}>{active.category_label} · {active.rule_id}</div>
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
                  <div className={`text-[11px] ${textMuted}`}>Target File</div>
                  <div className={`font-mono mt-0.5 truncate ${textPrimary}`}>
                    {active.file || active.package || "N/A"}
                    {active.line ? `:${active.line}` : ""}
                  </div>
                </div>
                <div>
                  <div className={`text-[11px] ${textMuted}`}>Evidence class · confidence</div>
                  <div className={`mt-0.5 ${textSecondary}`}>{humanize(active.classification?.toLowerCase(), "Unrecorded")} · {humanize(active.confidence?.toLowerCase(), "Unrecorded")}</div>
                </div>
              </div>

              <div>
                <div className={`text-xs font-semibold mb-1.5 ${textSecondary}`}>Technical Details</div>
                <p className={`text-xs leading-relaxed ${textSecondary}`}>{active.description || "No further detail recorded."}</p>
                {active.snippet && <pre className="mt-2 text-[11px] font-mono overflow-x-auto">{active.snippet}</pre>}
              </div>

              {active.recommendation && (
                <div
                  className={`text-xs rounded-lg px-3.5 py-2.5 border ${
                    isLight
                      ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                      : "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                  }`}
                >
                  <span className="font-semibold">Recommended Action: </span>
                  {active.recommendation}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
