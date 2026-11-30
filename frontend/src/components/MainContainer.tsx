import React from "react";

import { Moon, Sun, X } from "lucide-react";

import type { ScanListItem, ScanResult, Vulnerability } from "../types";

import { SeverityBadge } from "./Badges";

import { ScanControls } from "./ScanControls";

import { GlassSelect } from "./GlassSelect";

import GradientASCII from "./GradientASCII";

import { humanize, type Theme, type ThemeTokens } from "./themeTokens";



export type TabId =

  | "overview"

  | "vulnerabilities"

  | "sbom"

  | "graph"

  | "non_cve"

  | "pipeline"

  | "remediation"

  | "reports"

  | "diagnostics";



export interface NavItem {

  id: TabId;

  label: string;

  badge?: number;

}



interface MainContainerProps {

  theme: Theme;

  onToggleTheme: () => void;

  tokens: ThemeTokens;

  olderScans?: () => void;
  scans: ScanListItem[];

  activeId: string | null;

  onSelectScan: (scanId: string) => void;

  navItems: NavItem[];

  activeTab: TabId;

  onSelectTab: (tab: TabId) => void;

  syncState: "live" | "connecting" | "offline";

  latencyMs: number | null;

  scan: ScanResult | null;

  error: string;

  loading: boolean;

  onReloadScan: (scanId: string) => void;

  selectedVuln: Vulnerability | null;

  onCloseVuln: () => void;

  children: React.ReactNode;

}



export function MainContainer({

  theme,

  onToggleTheme,

  tokens,

  scans,
  olderScans,

  activeId,

  onSelectScan,

  navItems,

  activeTab,

  onSelectTab,

  syncState,

  latencyMs,

  scan,

  error,

  loading,

  onReloadScan,

  selectedVuln,

  onCloseVuln,

  children,

}: MainContainerProps) {

  const { isLight, glassCard, textPrimary, textSecondary, textMuted } = tokens;



  const assessment = scan?.risk_assessments?.find(a => a.finding_id === selectedVuln?.finding_id);
  const coverage = scan?.view.coverage;

  const scanOptions = scans.map((s) => ({

    value: s.scan_id,

    label: humanize(s.repo_name, "Repository"),

    sublabel: (s.commit_sha || s.scan_id).slice(0, 7),

  }));



  const mainShellClass = isLight

    ? "bg-white/70 backdrop-blur-2xl border border-slate-900/10 rounded-2xl shadow-sm p-4 flex flex-col w-full h-[calc(100vh-2rem)]"

    : "bg-slate-950/65 backdrop-blur-2xl border border-white/10 rounded-2xl shadow-2xl p-4 flex flex-col w-full h-[calc(100vh-2rem)]";



  return (

    <div

      className={`relative min-h-screen flex transition-colors duration-200 ${

        isLight ? "bg-[#EEF2F7] text-slate-900" : "bg-[#04060B] text-slate-100"

      }`}

    >

      {/* Interactive WebGL ASCII Gradient Background */}

      <div className={`fixed inset-0 z-0 pointer-events-none ${isLight ? "opacity-55" : "opacity-75"}`}>

        <GradientASCII

          colors={

            isLight

              ? ["#2563eb", "#38bdf8", "#818cf8", "#0ea5e9"]

              : ["#1e3fd8", "#38bdf8", "#818cf8", "#a5d8ff"]

          }

          shape="horizon"

          characters=" =+xX0S8#@"

          cellSize={18}

          density={0.85}

          glyphOpacity={0.85}

          gradientOpacity={0.9}

          glow={isLight ? 0.1 : 0.25}

          speed={0.8}

          lightMode={isLight}

        />

      </div>



      {/* Minimalist Translucent Glass Sidebar */}

      <aside

        className={`relative z-20 w-64 shrink-0 backdrop-blur-2xl border-r flex flex-col justify-between p-4 ${

          isLight ? "bg-white/65 border-slate-900/10" : "bg-slate-950/70 border-white/10"

        }`}

      >

        <div>

          <div className="flex items-center justify-between px-2 py-1.5 mb-5">

            <div>

              <div className={`font-semibold text-sm tracking-tight ${textPrimary}`}>StackParity</div>

              <div className={`text-[11px] mt-0.5 ${textMuted}`}>Post-CLI Security Review</div>

            </div>

            <button

              type="button"

              onClick={onToggleTheme}

              aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}

              className={`p-1.5 rounded-lg border transition-colors ${

                isLight

                  ? "bg-white/75 border-slate-900/10 text-slate-700 hover:bg-slate-900/5"

                  : "bg-white/[0.06] border-white/10 text-slate-300 hover:bg-white/10"

              }`}

            >

              {isLight ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}

            </button>

          </div>



          <div className="mb-5 px-1">

            <label className={`block text-[10px] font-medium uppercase tracking-widest mb-1.5 ${textMuted}`}>

              Active Scan

            </label>

            <GlassSelect

              value={activeId ?? ""}

              options={scanOptions}

              onChange={onSelectScan}

              placeholder="No CLI scans found"

              tokens={tokens}

            />

          </div>



          {olderScans && <button className="text-xs" onClick={olderScans}>Load older scans</button>}
          <ScanControls onComplete={onSelectScan} />

          <nav className="space-y-0.5">

            {navItems.map((item) => {

              const active = activeTab === item.id;

              return (

                <button

                  key={item.id}

                  onClick={() => onSelectTab(item.id)}

                  className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all ${

                    active

                      ? isLight

                        ? "bg-slate-900/10 text-slate-900 border border-slate-900/15 shadow-xs"

                        : "bg-white/10 text-white border border-white/15 shadow-sm"

                      : isLight

                      ? "text-slate-600 hover:bg-slate-900/[0.05] hover:text-slate-900 border border-transparent"

                      : "text-slate-400 hover:bg-white/[0.05] hover:text-slate-100 border border-transparent"

                  }`}

                >

                  <span>{item.label}</span>

                  {item.badge !== undefined && item.badge > 0 && (

                    <span

                      className={`px-1.5 py-0.5 rounded-md text-[10px] font-mono tabular-nums ${

                        isLight ? "bg-slate-900/[0.07] text-slate-700" : "bg-white/[0.07] text-slate-300"

                      }`}

                    >

                      {item.badge}

                    </span>

                  )}

                </button>

              );

            })}

          </nav>

        </div>



        <div

          className={`border-t pt-3 px-2 text-[11px] ${

            isLight ? "border-slate-900/10 text-slate-500" : "border-white/10 text-slate-400"

          }`}

        >

          <div className="flex items-center justify-between">

            <span className="flex items-center gap-1.5">

              <span

                className={`w-1.5 h-1.5 rounded-full ${

                  syncState === "live"

                    ? "bg-emerald-500"

                    : syncState === "connecting"

                    ? "bg-amber-500"

                    : "bg-rose-500"

                }`}

              />

              {syncState === "live" ? "Live Sync" : syncState === "connecting" ? "Connecting" : "Reconnecting"}

            </span>

            {latencyMs !== null && (

              <span className={`font-mono tabular-nums ${textSecondary}`}>{latencyMs} ms</span>

            )}

          </div>

        </div>

      </aside>



      {/* Single Unified Fixed-Size Main Component Shell */}

      <main className="relative z-10 flex-1 min-w-0 flex items-center justify-center p-4 overflow-hidden">

        <div className={mainShellClass}>

          {error && (
            <p role="alert" className="text-xs mb-2 px-3 py-2 rounded-lg border border-rose-500/40 text-rose-500">
              {error}
            </p>
          )}

          {coverage && !coverage.complete && (
            <details
              className="text-xs mb-2 px-3 py-2 rounded-lg border border-amber-500/40 max-h-32 overflow-auto"
              open={coverage.vulnerability.state === "not_assessed"}
            >
              <summary className="text-amber-500 font-medium">
                Incomplete coverage. A missing finding is not proof of safety.
              </summary>
              <ul className="list-disc pl-5 mt-1">{coverage.gaps.map((gap) => <li key={gap}>{gap}</li>)}</ul>
            </details>
          )}

          {scan?.limitations?.length ? <details className="text-xs mb-2 max-h-32 overflow-auto"><summary>Scan limitations ({scan.limitations.length})</summary><ul>{scan.limitations.map((line, i) => <li key={i}>{line}</li>)}</ul></details> : null}

          {loading && !scan ? (

            <div className={`flex-1 flex items-center justify-center text-xs ${textMuted}`}>Loading scan results...</div>

          ) : !scan ? (

            <div className="flex-1 flex items-center justify-center">

              <div className={`max-w-lg p-8 text-center ${glassCard}`}>

                <h2 className={`text-sm font-semibold ${textPrimary}`}>{error ? "Scan results unavailable" : "No scan yet"}</h2>

                <p className={`text-xs mt-2 leading-relaxed ${textMuted}`}>

                  Run{" "}

                  <code

                    className={`px-1.5 py-0.5 rounded font-mono ${

                      isLight ? "bg-slate-900/10 text-blue-700" : "bg-white/10 text-blue-300"

                    }`}

                  >

                    stackparity scan .

                  </code>{" "}

                  in your terminal. The dashboard syncs automatically when the scan completes.

                </p>

              </div>

            </div>

          ) : (

            <>

              <header

                className={`shrink-0 flex flex-wrap items-center justify-between gap-3 pb-3 mb-3 border-b ${

                  isLight ? "border-slate-900/10" : "border-white/10"

                }`}

              >

                <div className="flex items-center gap-3">

                  <span className={`font-semibold text-sm ${textPrimary}`}>{humanize(scan.repo.name)}</span>

                  <span

                    className={`text-xs font-mono px-2 py-0.5 rounded-md border ${

                      isLight

                        ? "bg-slate-900/[0.05] border-slate-900/10 text-slate-700"

                        : "bg-white/[0.06] border-white/10 text-slate-300"

                    }`}

                  >

                    {scan.repo.commit_sha?.slice(0, 8) || "N/A"}

                  </span>

                  <span className="text-xs">{humanize(scan.status)}</span>

                  <button className="text-xs underline" disabled={loading} onClick={() => onReloadScan(scan.repo.scan_id)}>

                    {loading ? "Refreshing..." : "Refresh"}

                  </button>

                </div>

                <div className={`text-xs font-mono tabular-nums ${textMuted}`}>

                  {scan.view.counts.components} pkgs ·{" "}
                  {coverage?.vulnerability.state === "not_assessed" ? "CVEs not assessed" : `${scan.view.counts.vulnerabilities} CVEs`} ·{" "}
                  {scan.view.counts.non_cve} non-CVE · {scan.view.counts.remediations} fixes

                </div>

              </header>



              {/* Active Page Component Sitting Inside the Fixed Main Shell */}

              <div className="flex-1 min-h-0 flex flex-col overflow-hidden">{children}</div>

            </>

          )}

        </div>

      </main>



      {/* Translucent Glass Vulnerability Detail Drawer */}

      {selectedVuln && (

        <div

          className={`fixed inset-y-0 right-0 w-96 backdrop-blur-2xl border-l p-5 shadow-2xl overflow-y-auto z-50 ${

            isLight ? "bg-white/85 border-slate-900/10" : "bg-slate-950/85 border-white/10"

          }`}

        >

          <div className="flex items-center justify-between mb-4">

            <span className={`font-mono text-sm font-semibold ${isLight ? "text-blue-600" : "text-blue-400"}`}>

              {selectedVuln.primary_id}

            </span>

            <button

              onClick={onCloseVuln}

              className={`${textMuted} ${isLight ? "hover:text-slate-900" : "hover:text-white"}`}

            >

              <X className="w-4 h-4" />

            </button>

          </div>

          <div className="space-y-4 text-xs">

            <div className="flex items-center gap-2">

              <SeverityBadge severity={selectedVuln.severity} light={isLight} />

              {selectedVuln.cvss_score != null && (

                <span className={`font-mono ${textSecondary}`}>CVSS {selectedVuln.cvss_score}</span>

              )}

              {selectedVuln.epss != null && (

                <span className={`font-mono ${textMuted}`}>EPSS {(selectedVuln.epss * 100).toFixed(1)}%</span>

              )}

            </div>

            <div>

              <div className={`${textMuted} mb-0.5`}>Package</div>

              <div className={`font-mono ${textPrimary}`}>

                {selectedVuln.package_name}@{selectedVuln.installed_version} ({selectedVuln.ecosystem})

              </div>

            </div>

            <div>

              <div className={`${textMuted} mb-0.5`}>Fixed Versions</div>

              <div className={`font-mono ${isLight ? "text-emerald-600" : "text-emerald-400"}`}>

                {selectedVuln.fixed_versions?.join(", ") || "No published fix"}

              </div>

            </div>

            <p>Advisory status · {humanize(selectedVuln.affected_status, "Unknown")}</p>
            {assessment && <p>Contextual risk · {assessment.label} · {assessment.score ?? "Unscored"} · {assessment.priority}</p>}
            {selectedVuln.source_packages?.length > 0 && <p>Affected through · {selectedVuln.source_packages.join(", ")}</p>}
            {selectedVuln.summary && (

              <div>

                <div className={`${textMuted} mb-1`}>Summary</div>

                <p className={`leading-relaxed ${textSecondary}`}>{selectedVuln.summary}</p>

              </div>

            )}

          </div>

        </div>

      )}

    </div>

  );

}

