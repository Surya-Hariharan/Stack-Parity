import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { SeverityBadge } from "../components/Badges";
import type { ThemeTokens } from "../components/themeTokens";
import type { ScanResult } from "../types";

const SEV_META: Array<{ key: string; label: string; color: string; gradient: string }> = [
  { key: "CRITICAL", label: "Critical", color: "#F43F5E", gradient: "linear-gradient(90deg, #E11D48, #FB7185)" },
  { key: "HIGH", label: "High", color: "#FB923C", gradient: "linear-gradient(90deg, #EA580C, #FDBA74)" },
  { key: "MEDIUM", label: "Medium", color: "#FACC15", gradient: "linear-gradient(90deg, #CA8A04, #FDE047)" },
  { key: "LOW", label: "Low", color: "#38BDF8", gradient: "linear-gradient(90deg, #0284C7, #7DD3FC)" },
  { key: "INFO", label: "Informational", color: "#CBD5E1", gradient: "#CBD5E1" },
  { key: "UNKNOWN", label: "Unknown", color: "#94A3B8", gradient: "#94A3B8" },
];

// Cohesive Slate / Indigo / Cyan / Teal palette
const ECO_COLORS = ["#6366F1", "#38BDF8", "#14B8A6", "#818CF8", "#0EA5E9", "#64748B"];

export function OverviewPage({ scan, tokens }: { scan: ScanResult; tokens: ThemeTokens }) {
  const { counts, coverage, exposure, top_findings: topFindings, severity, ecosystems } = scan.view;
  const hasAdvisoryData = coverage.vulnerability.state !== "not_assessed" || counts.vulnerabilities > 0;
  const advisoryCount = (count: number) => hasAdvisoryData ? count : "n/a";
  const bySeverity = Object.fromEntries(severity.map((row) => [row.severity, row]));
  const maxCount = Math.max(...severity.map((row) => row.count), 1);
  const sevRows = SEV_META.map((m) => ({
    ...m,
    count: bySeverity[m.key]?.count ?? 0,
    pct: bySeverity[m.key]?.percent ?? 0,
    barPct: ((bySeverity[m.key]?.count ?? 0) / maxCount) * 100,
  }));
  const ecoChartData = ecosystems.map((e, idx) => ({
    name: e.name,
    value: e.count,
    pct: e.percent,
    color: ECO_COLORS[idx % ECO_COLORS.length],
  }));
  const policy = scan.policy_result;

  const { isLight, glassCard, textPrimary, textSecondary, textMuted } = tokens;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 shrink-0">
        <KpiCard label="Advisory Findings" value={advisoryCount(counts.vulnerabilities)} accent={textPrimary} tokens={tokens} />
        <KpiCard
          label="Critical CVEs"
          value={advisoryCount(bySeverity.CRITICAL?.count ?? 0)}
          accent={isLight ? "text-rose-600" : "text-rose-400"}
          tokens={tokens}
        />
        <KpiCard
          label="High CVEs"
          value={advisoryCount(bySeverity.HIGH?.count ?? 0)}
          accent={isLight ? "text-orange-600" : "text-orange-400"}
          tokens={tokens}
        />
        <KpiCard
          label="SBOM Packages"
          value={counts.components}
          accent={isLight ? "text-sky-600" : "text-sky-400"}
          tokens={tokens}
        />
        <KpiCard
          label="Dependency Proposals"
          value={counts.remediations}
          accent={isLight ? "text-teal-600" : "text-teal-400"}
          tokens={tokens}
        />
      </div>

      {policy && (
        <div className={`shrink-0 px-4 py-2 text-xs flex flex-wrap items-center gap-3 ${glassCard}`}>
          <span className={`font-semibold ${policy.passed ? "text-emerald-500" : "text-rose-500"}`}>
            Policy gate {policy.passed ? "passed" : "failed"}
          </span>
          <span className={textMuted}>
            {policy.policy} · {policy.blocking} blocking · {policy.warnings} warning(s)
            {coverage.complete ? "" : " · evaluated on incomplete coverage"}
          </span>
        </div>
      )}

      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
        {/* Left Column: Compact Severity Distribution + Priority Exposure Component */}
        <div className="min-w-0 flex flex-col gap-3 min-h-0">
          <div className={`p-4 shrink-0 ${glassCard}`}>
            <div className="flex items-center justify-between mb-3">
              <h3 className={`text-xs font-semibold uppercase tracking-wider ${textSecondary}`}>
                Severity Distribution
              </h3>
              <span className={`text-[11px] font-mono tabular-nums ${textMuted}`}>{hasAdvisoryData ? `${counts.vulnerabilities} recorded` : "not assessed"}</span>
            </div>

            {/* Segmented proportional progress bar */}
            <div
              className={`w-full h-2.5 rounded-full overflow-hidden flex gap-1 p-0.5 mb-3.5 ${
                isLight ? "bg-slate-900/[0.06]" : "bg-white/[0.05]"
              }`}
            >
              {counts.vulnerabilities > 0 &&
                sevRows.map(
                  (r) =>
                    r.count > 0 && (
                      <div
                        key={r.key}
                        style={{ width: `${r.pct}%`, background: r.gradient }}
                        className="h-full rounded-full transition-all duration-500"
                        title={`${r.label}: ${r.count} (${r.pct}%)`}
                      />
                    )
                )}
            </div>

            <div className="grid grid-cols-2 gap-x-5 gap-y-2.5">
              {sevRows.map((row) => (
                <div key={row.key} className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="flex items-center gap-1.5">
                      <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: row.color }} />
                      <span className={`font-medium ${textPrimary}`}>{row.label}</span>
                    </span>
                    <span className={`font-mono tabular-nums ${textMuted}`}>
                      {advisoryCount(row.count)}{hasAdvisoryData ? ` · ${row.pct}%` : ""}
                    </span>
                  </div>
                  <div
                    className={`w-full h-1.5 rounded-full overflow-hidden ${
                      isLight ? "bg-slate-900/[0.06]" : "bg-white/[0.06]"
                    }`}
                  >
                    <div
                      className="h-full rounded-full transition-all duration-500"
                      style={{
                        width: `${row.barPct}%`,
                        background: row.gradient,
                        boxShadow: row.count > 0 ? `0 0 8px ${row.color}55` : "none",
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Priority Exposure & Posture */}
          <div className={`p-4 flex-1 min-h-0 flex flex-col overflow-hidden ${glassCard}`}>
            <div className="flex items-center justify-between mb-2.5 shrink-0">
              <h3 className={`text-xs font-semibold uppercase tracking-wider ${textSecondary}`}>
                Priority Exposure & Posture
              </h3>
              <div className={`flex items-center gap-2 text-[11px] font-mono tabular-nums ${textMuted}`}>
                <span>{hasAdvisoryData ? `${exposure.direct} direct · ${exposure.fixable} fixable · ${exposure.kev} KEV` : "not assessed"}</span>
              </div>
            </div>

            <div
              className={`flex-1 min-h-0 overflow-y-auto no-scrollbar ${
                isLight ? "divide-y divide-slate-900/[0.07]" : "divide-y divide-white/[0.06]"
              }`}
            >
              {topFindings.length === 0 ? (
                <div className={`h-full flex items-center justify-center text-xs ${textMuted}`}>
                  {coverage.vulnerability.state === "assessed" ? "No known vulnerability found." : coverage.vulnerability.reason}
                </div>
              ) : (
                topFindings.map((v) => (
                  <div key={v.finding_id} className="py-2 flex items-center justify-between gap-2 text-xs">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={`font-mono font-medium ${isLight ? "text-indigo-600" : "text-sky-400"}`}>
                          {v.primary_id}
                        </span>
                        <span className={`truncate font-medium ${textPrimary}`}>
                          {v.package_name}@{v.installed_version}
                        </span>
                      </div>
                      <div className={`text-[11px] ${textMuted}`}>
                        {v.ecosystem} · CVSS {v.cvss_score ?? "N/A"} ·{" "}
                        {v.fixed_version ? `Fix: ${v.fixed_version}` : "No fix"}{v.priority ? ` · ${v.priority}` : ""}
                      </div>
                    </div>
                    <SeverityBadge severity={v.severity} light={isLight} />
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Right Column: Refined Donut Pie Chart */}
        <div className={`min-w-0 p-5 flex flex-col ${glassCard}`}>
          <div className="flex items-center justify-between mb-2 shrink-0">
            <h3 className={`text-xs font-semibold uppercase tracking-wider ${textSecondary}`}>
              Ecosystem Breakdown
            </h3>
            <span className={`text-xs font-mono tabular-nums ${textMuted}`}>{counts.components} components</span>
          </div>
          {ecoChartData.length === 0 ? (
            <div className={`flex-1 flex items-center justify-center text-xs ${textMuted}`}>
              No SBOM ecosystem data recorded.
            </div>
          ) : (
            <div className="flex-1 min-h-0 min-w-0 flex items-center gap-4">
              <div className="relative flex-1 h-full min-w-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={ecoChartData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={62}
                      outerRadius={94}
                      paddingAngle={4}
                      cornerRadius={6}
                      stroke="none"
                    >
                      {ecoChartData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: isLight ? "rgba(255,255,255,0.95)" : "rgba(15,23,42,0.92)",
                        border: isLight ? "1px solid rgba(15,23,42,0.12)" : "1px solid rgba(255,255,255,0.12)",
                        color: isLight ? "#0f172a" : "#f1f5f9",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className={`text-2xl font-semibold font-mono tabular-nums ${textPrimary}`}>
                    {counts.components}
                  </span>
                  <span className={`text-[10px] uppercase tracking-wider ${textMuted}`}>Components</span>
                </div>
              </div>

              <div className="w-44 space-y-2.5 text-xs shrink-0">
                {ecoChartData.map((e) => (
                  <div key={e.name} className="flex items-center justify-between gap-2">
                    <span className={`flex items-center gap-2 truncate ${textSecondary}`}>
                      <span className="w-2.5 h-2.5 rounded-sm shrink-0" style={{ background: e.color }} />
                      <span className="truncate">{e.name}</span>
                    </span>
                    <span className={`font-mono tabular-nums text-[11px] ${textMuted}`}>
                      {e.value} · {e.pct}%
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function KpiCard({
  label,
  value,
  accent,
  tokens,
}: {
  label: string;
  value: number | string;
  accent: string;
  tokens: ThemeTokens;
}) {
  return (
    <div className={`p-3.5 h-[82px] flex flex-col justify-between ${tokens.glassCard}`}>
      <div className={`text-[11px] font-medium truncate ${tokens.textMuted}`}>{label}</div>
      <div className={`text-2xl font-semibold font-mono tabular-nums ${accent}`}>{value}</div>
    </div>
  );
}
