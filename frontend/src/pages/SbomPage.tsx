import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { GlassSelect } from "../components/GlassSelect";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { ScanResult } from "../types";

export function SbomPage({ scan, tokens }: { scan: ScanResult; tokens: ThemeTokens }) {
  const [limit, setLimit] = useState(200);
  const [query, setQuery] = useState("");
  const [eco, setEco] = useState("ALL");
  const [svc, setSvc] = useState("ALL");

  const comps = scan.components ?? [];

  const ecosystems = useMemo(() => {
    const uniq = Array.from(new Set(comps.map((c) => c.ecosystem || c.purl_type || "unknown"))).sort();
    return [{ value: "ALL", label: "All Ecosystems" }, ...uniq.map((e) => ({ value: e, label: e }))];
  }, [comps]);

  const services = useMemo(() => {
    const uniq = Array.from(new Set(comps.map((c) => c.service_dir || "."))).sort();
    return [{ value: "ALL", label: "All Services" }, ...uniq.map((s) => ({ value: s, label: s }))];
  }, [comps]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return comps.filter((c) => {
      const cEco = c.ecosystem || c.purl_type || "unknown";
      const cSvc = c.service_dir || ".";
      if (eco !== "ALL" && cEco !== eco) return false;
      if (svc !== "ALL" && cSvc !== svc) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        cEco.toLowerCase().includes(q) ||
        (c.version || "").toLowerCase().includes(q) ||
        (c.purl || "").toLowerCase().includes(q)
      );
    });
  }, [comps, query, eco, svc]);

  const { isLight, glassCard, glassInput, textPrimary, textSecondary, textMuted, tableHead, rowDivider, rowHover } =
    tokens;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className="text-xs flex flex-wrap gap-3">
        <span>Inventory quality · {scan.quality?.inventory_status || "Unrecorded"}</span>
        <span>SBOM validation · {String(scan.sbom?.fused_validation?.valid ?? scan.sbom?.validation?.valid ?? "Unrecorded")}</span>
        <span>Ecosystems · {scan.inspection?.ecosystems?.join(", ") || "None recorded"}</span>
        {(scan.inspection?.technologies ?? []).map((tech) => (
          <span key={`${tech.type}-${tech.name}`} className={tech.support === "supported" ? "" : "text-amber-500"}>
            {tech.name} · {tech.support}
          </span>
        ))}
        <span>Frameworks · {scan.inspection?.frameworks?.map(f => f.name).join(", ") || "None recorded"}</span>
      </div>
      <div className={`relative z-30 shrink-0 flex flex-wrap items-center gap-3 p-3 ${glassCard}`}>
        <div className="relative flex-1 min-w-[220px]">
          <Search className={`w-3.5 h-3.5 absolute left-3 top-2.5 ${textMuted}`} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search SBOM packages by name, version, or PURL..."
            className={`w-full pl-9 pr-3 py-1.5 ${glassInput}`}
          />
        </div>
        <GlassSelect value={eco} options={ecosystems} onChange={setEco} tokens={tokens} className="w-40" />
        <GlassSelect value={svc} options={services} onChange={setSvc} tokens={tokens} className="w-36" />
      </div>

      <div className={`${glassCard} relative z-10 flex-1 min-h-0 overflow-y-auto no-scrollbar`}>
        <table className="w-full text-left text-xs">
          <thead className={`sticky top-0 z-10 backdrop-blur-md ${tableHead}`}>
            <tr>
              <th className="px-4 py-3 font-medium">Package</th>
              <th className="px-4 py-3 font-medium">Version</th>
              <th className="px-4 py-3 font-medium">Ecosystem</th>
              <th className="px-4 py-3 font-medium">Service</th>
              <th className="px-4 py-3 font-medium">License</th>
              <th className="px-4 py-3 font-medium">Scope</th>
              <th className="px-4 py-3 font-medium">Integrity</th>
            </tr>
          </thead>
          <tbody className={rowDivider}>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className={`px-4 py-10 text-center ${textMuted}`}>
                  {comps.length ? "No component matches these filters." : "No SBOM components recorded."}
                </td>
              </tr>
            ) : (
              filtered.slice(0, limit).map((c, idx) => {
                const lic = c.licenses?.length ? c.licenses.join(", ") : c.license || "N/A";
                const integ = c.integrity?.status || "N/A";
                return (
                  <tr key={`${c.name}-${c.version}-${idx}`} className={rowHover}>
                    <td className={`px-4 py-2.5 font-medium ${textPrimary}`}>{c.name}</td>
                    <td className={`px-4 py-2.5 font-mono ${textSecondary}`}>{c.version || "unresolved"}</td>
                    <td className={`px-4 py-2.5 ${textMuted}`}>{c.ecosystem || c.purl_type || "N/A"}</td>
                    <td className={`px-4 py-2.5 font-mono ${textMuted}`}>{c.service_dir || "."}</td>
                    <td className={`px-4 py-2.5 ${textSecondary}`}>{lic}</td>
                    <td className={`px-4 py-2.5 ${textMuted}`}>{humanize(c.scope, "Unrecorded")}</td>
                    <td
                      className={`px-4 py-2.5 font-mono ${
                        integ === "verified"
                          ? isLight
                            ? "text-emerald-600"
                            : "text-emerald-400"
                          : integ === "mismatch"
                          ? isLight
                            ? "text-red-600"
                            : "text-red-400"
                          : textMuted
                      }`}
                    >
                      {humanize(integ)}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
        {filtered.length > limit && <button onClick={() => setLimit(limit + 200)}>Show more ({filtered.length - limit} remaining)</button>}
      </div>
    </div>
  );
}
