import { useState, type MouseEvent } from "react";
import { Download } from "lucide-react";
import type { ThemeTokens } from "../components/themeTokens";
import type { ScanResult } from "../types";

export function ReportsPage({ scan, tokens }: { scan: ScanResult; tokens: ThemeTokens }) {
  const { isLight, glassCard, textPrimary, textMuted } = tokens;

  const [error, setError] = useState("");

  // fetch first so a failed export shows the backend's reason instead of replacing the dashboard
  const download = async (event: MouseEvent<HTMLAnchorElement>, url: string, kind: string) => {
    event.preventDefault();
    setError("");
    try {
      const res = await fetch(url);
      if (!res.ok) {
        const detail = await res.json().catch(() => null);
        throw new Error(detail?.error || `Request failed (${res.status})`);
      }
      const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? `${kind}.txt`;
      const href = URL.createObjectURL(await res.blob());
      const link = document.createElement("a");
      link.href = href;
      link.download = name;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(href), 1000);
    } catch (err) {
      setError(`Export failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const exportsList = [
    { kind: "sarif", label: "SARIF 2.1.0 (Code Scanning)" },
    { kind: "vex", label: "CycloneDX VEX (Exploitability)" },
    { kind: "sbom", label: "CycloneDX SBOM (JSON)" },
    { kind: "vulnerabilities", label: "Vulnerability Findings (JSON)" },
    { kind: "consolidated", label: "Consolidated Report (JSON)" },
    { kind: "markdown", label: "Security Report (Markdown)" },
    { kind: "html", label: "Security Report (HTML)" },
  ];

  return (
    <div className={`p-6 h-full flex flex-col justify-between ${glassCard}`}>
      <div>
        <h3 className={`text-sm font-semibold ${textPrimary}`}>Security Artifacts & Exchange Formats</h3>
        <p className={`text-xs mt-1 ${textMuted}`}>
          Export machine-readable feeds and audit reports from the active scan.
        </p>
        {error && <p role="alert" className="text-xs mt-3 text-rose-500">{error}</p>}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 mt-5">
          {exportsList.map((exp) => (
            <a
              key={exp.kind}
              href={`/api/scans/${encodeURIComponent(scan.repo.scan_id)}/export/${exp.kind}`}
              onClick={(e) => download(e, e.currentTarget.href, exp.kind)}
              className={`flex items-center justify-between px-4 py-3 rounded-lg border text-xs font-medium transition-colors ${
                isLight
                  ? "bg-white/75 border-slate-900/10 hover:border-blue-500/50 text-slate-800"
                  : "bg-slate-950/55 border-white/10 hover:border-blue-400/50 text-slate-200"
              }`}
            >
              <span>{exp.label}</span>
              <Download className={`w-3.5 h-3.5 ${textMuted}`} />
            </a>
          ))}
        </div>
      </div>
      <div
        className={`text-[11px] font-mono pt-3 border-t ${
          isLight ? "border-slate-900/10 text-slate-500" : "border-white/10 text-slate-400"
        }`}
      >
        Active Scan ID: {scan.repo.scan_id}
      </div>
    </div>
  );
}
