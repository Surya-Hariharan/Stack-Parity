import { useEffect, useState } from "react";
import { MainContainer, type NavItem, type TabId } from "./components/MainContainer";
import { getThemeTokens, type Theme } from "./components/themeTokens";
import { useScanSync } from "./hooks/useScanSync";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { GraphPage } from "./pages/GraphPage";
import { NonCvePage } from "./pages/NonCvePage";
import { OverviewPage } from "./pages/OverviewPage";
import { PipelinePage } from "./pages/PipelinePage";
import { RemediationPage } from "./pages/RemediationPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SbomPage } from "./pages/SbomPage";
import { VulnerabilitiesPage } from "./pages/VulnerabilitiesPage";
import type { Vulnerability } from "./types";

export default function App() {
  const { olderScans, moreHistory, error, scans, activeId, scan, loading, syncState, latencyMs, selectScan, loadScan, submitDecision, runRemediation } = useScanSync();
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      return localStorage.getItem("sp-theme") === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });
  const [tab, setTab] = useState<TabId>("overview");
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem("sp-theme", theme);
    } catch {
      // storage may be unavailable (private window); the theme still applies for this session
    }
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  useEffect(() => setSelectedVuln(null), [activeId]);

  const tokens = getThemeTokens(theme === "light");

  const counts = scan?.view.counts;

  const navItems: NavItem[] = [
    { id: "overview", label: "Overview" },
    { id: "vulnerabilities", label: "Vulnerabilities", badge: counts?.vulnerabilities },
    { id: "sbom", label: "SBOM Explorer", badge: counts?.components },
    { id: "graph", label: "Dependency Graph", badge: counts?.graph_nodes },
    { id: "non_cve", label: "Non-CVE & Changes", badge: counts?.non_cve },
    { id: "pipeline", label: "Pipeline & Containers", badge: counts?.pipeline },
    { id: "remediation", label: "Remediation", badge: scan?.remediation_lifecycle?.length ?? counts?.remediations },
    { id: "reports", label: "Reports & Exports" },
    { id: "diagnostics", label: "Diagnostics" },
  ];

  return (
    <MainContainer
      theme={theme}
      onToggleTheme={() => setTheme(theme === "light" ? "dark" : "light")}
      tokens={tokens}
      olderScans={moreHistory ? olderScans : undefined}
      scans={scans}
      activeId={activeId}
      onSelectScan={selectScan}
      navItems={navItems}
      activeTab={tab}
      onSelectTab={setTab}
      syncState={syncState}
      latencyMs={latencyMs}
      scan={scan}
      error={error}
      loading={loading}
      onReloadScan={loadScan}
      selectedVuln={selectedVuln}
      onCloseVuln={() => setSelectedVuln(null)}
    >
      {scan && tab === "overview" && <OverviewPage key={activeId} scan={scan} tokens={tokens} />}
      {scan && tab === "vulnerabilities" && (
        <VulnerabilitiesPage key={activeId} scan={scan} tokens={tokens} onSelect={setSelectedVuln} />
      )}
      {scan && tab === "sbom" && <SbomPage key={activeId} scan={scan} tokens={tokens} />}
      {scan && tab === "graph" && <GraphPage key={activeId} scan={scan} tokens={tokens} />}
      {scan && tab === "non_cve" && <NonCvePage key={activeId} scan={scan} tokens={tokens} />}
      {scan && tab === "pipeline" && <PipelinePage key={activeId} scan={scan} tokens={tokens} />}
      {scan && tab === "remediation" && (
        <RemediationPage key={activeId} scan={scan} tokens={tokens} onDecision={submitDecision} onRun={runRemediation} />
      )}
      {scan && tab === "reports" && <ReportsPage key={activeId} scan={scan} tokens={tokens} />}
      {scan && tab === "diagnostics" && <DiagnosticsPage key={activeId} scan={scan} tokens={tokens} />}
    </MainContainer>
  );
}
