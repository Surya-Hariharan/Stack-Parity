import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { SeverityBadge } from "../components/Badges";
import { GlassSelect } from "../components/GlassSelect";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { ScanResult, Vulnerability } from "../types";

export function VulnerabilitiesPage({
  scan,
  tokens,
  onSelect,
}: {
  scan: ScanResult;
  tokens: ThemeTokens;
  onSelect: (v: Vulnerability) => void;
}) {
  const [limit, setLimit] = useState(150);
  const [query, setQuery] = useState("");
  const [sev, setSev] = useState("ALL");
  const [eco, setEco] = useState("ALL");
  const vulns = scan.vulnerabilities ?? [];

  const ecosystems = useMemo(() => {
    const uniq = Array.from(new Set(vulns.map((v) => v.ecosystem).filter(Boolean))).sort();
    return [{ value: "ALL", label: "All Ecosystems" }, ...uniq.map((e) => ({ value: e, label: e }))];
  }, [vulns]);

  const severities = useMemo(() => {
    const present = Array.from(new Set(vulns.map((v) => (v.severity || "UNKNOWN").toUpperCase())));
    const order = scan.view.severity.map(({ severity }) => severity);
    const sorted = present.sort((a, b) => order.indexOf(a) - order.indexOf(b));
    return ["ALL", ...sorted];
  }, [vulns, scan.view.severity]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return vulns.filter((v) => {
      if (sev !== "ALL" && (v.severity || "UNKNOWN").toUpperCase() !== sev) return false;
      if (eco !== "ALL" && v.ecosystem !== eco) return false;
      if (!q) return true;
      return (
        v.primary_id.toLowerCase().includes(q) ||
        v.package_name.toLowerCase().includes(q) ||
        v.ecosystem.toLowerCase().includes(q)
      );
    });
  }, [vulns, query, sev, eco]);

  const { isLight, glassCard, glassInput, textPrimary, textSecondary, textMuted, tableHead, rowDivider, rowHover } =
    tokens;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className={`relative z-30 shrink-0 flex flex-wrap items-center gap-3 p-3 ${glassCard}`}>
        <div className="relative flex-1 min-w-[220px]">
          <Search className={`w-3.5 h-3.5 absolute left-3 top-2.5 ${textMuted}`} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by CVE ID, package, or ecosystem..."
            className={`w-full pl-9 pr-3 py-1.5 ${glassInput}`}
          />
        </div>
        <div className="flex items-center gap-1">
          {severities.map((s) => (
            <button
              key={s}
              onClick={() => setSev(s)}
              className={`px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors ${
                sev === s
                  ? isLight
                    ? "bg-slate-900/10 text-slate-900 border border-slate-900/15"
                    : "bg-white/15 text-white border border-white/20"
                  : isLight
                  ? "text-slate-600 hover:bg-slate-900/[0.05] border border-transparent"
                  : "text-slate-400 hover:bg-white/[0.06] hover:text-slate-200 border border-transparent"
              }`}
            >
              {s}
            </button>
          ))}
        </div>
        <GlassSelect value={eco} options={ecosystems} onChange={setEco} tokens={tokens} className="w-44" />
      </div>

      <div className={`${glassCard} relative z-10 flex-1 min-h-0 overflow-y-auto no-scrollbar`}>
        <table className="w-full text-left text-xs">
          <thead className={`sticky top-0 z-10 backdrop-blur-md ${tableHead}`}>
            <tr>
              <th className="px-4 py-3 font-medium">ID</th>
              <th className="px-4 py-3 font-medium">Package</th>
              <th className="px-4 py-3 font-medium">Ecosystem</th>
              <th className="px-4 py-3 font-medium">Severity</th>
              <th className="px-4 py-3 font-medium">CVSS</th>
              <th className="px-4 py-3 font-medium">Fixed In</th>
              <th className="px-4 py-3 font-medium">Type</th>
            </tr>
          </thead>
          <tbody className={rowDivider}>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className={`px-4 py-10 text-center ${textMuted}`}>
                  {vulns.length
                    ? "No vulnerability matches these filters."
                    : scan.view.coverage.vulnerability.state === "assessed"
                    ? "No known vulnerability found for the inventoried components."
                    : `Vulnerabilities ${scan.view.coverage.vulnerability.state.replace("_", " ")}: ${scan.view.coverage.vulnerability.reason}`}
                </td>
              </tr>
            ) : (
              filtered.slice(0, limit).map((v) => (
                <tr
                  key={v.finding_id}
                  onClick={() => onSelect(v)}
                  className={`${rowHover} cursor-pointer transition-colors`}
                >
                  <td className={`px-4 py-2.5 font-mono ${isLight ? "text-blue-600" : "text-blue-400"}`}>
                    {v.primary_id}
                  </td>
                  <td className={`px-4 py-2.5 font-medium ${textPrimary}`}>
                    {v.package_name} <span className={`font-mono ${textMuted}`}>{v.installed_version}</span>
                  </td>
                  <td className={`px-4 py-2.5 ${textSecondary}`}>{v.ecosystem}</td>
                  <td className="px-4 py-2.5">
                    <SeverityBadge severity={v.severity} light={isLight} />
                  </td>
                  <td className={`px-4 py-2.5 font-mono tabular-nums ${textSecondary}`}>{v.cvss_score ?? "N/A"}</td>
                  <td className={`px-4 py-2.5 font-mono ${isLight ? "text-emerald-600" : "text-emerald-400"}`}>
                    {v.fixed_versions?.slice(0, 2).join(", ") || "None"}
                  </td>
                  <td className={`px-4 py-2.5 ${textMuted}`}>{humanize(v.dependency_type)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
        {filtered.length > limit && <button onClick={() => setLimit(limit + 150)}>Show more ({filtered.length - limit} remaining)</button>}
      </div>
    </div>
  );
}
