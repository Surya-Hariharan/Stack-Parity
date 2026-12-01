import { useEffect, useState, type ReactNode } from "react";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { Diagnostics, ScanResult } from "../types";

export function DiagnosticsPage({ scan, tokens }: { scan: ScanResult; tokens: ThemeTokens }) {
  const [info, setInfo] = useState<Diagnostics | null>(null);
  const [error, setError] = useState("");
  const { glassCard, textPrimary, textSecondary, textMuted } = tokens;

  useEffect(() => {
    let mounted = true;
    fetch("/api/diagnostics")
      .then(async (res) => {
        if (!res.ok) throw new Error(`Diagnostics unavailable (${res.status})`);
        const data: Diagnostics = await res.json();
        if (mounted) setInfo(data);
      })
      .catch((err) => mounted && setError(String(err)));
    return () => {
      mounted = false;
    };
  }, []);

  const section = (title: string, children: ReactNode) => (
    <section className={`p-4 text-xs space-y-1.5 ${glassCard}`}>
      <h3 className={`font-semibold uppercase tracking-wider ${textSecondary}`}>{title}</h3>
      {children}
    </section>
  );
  const row = (key: string, name: string, state: string, detail?: string | null) => (
    <div key={key} className="flex flex-wrap justify-between gap-2">
      <span className={textPrimary}>{name}</span>
      <span className={textMuted}>
        {state}
        {detail ? ` · ${detail}` : ""}
      </span>
    </div>
  );

  const steps = (scan.agents ?? []).flatMap((a) => a.steps.map((s) => ({ ...s, agent: a.agent })));
  const policy = scan.policy_result;

  return (
    <div className="h-full overflow-y-auto no-scrollbar grid grid-cols-1 lg:grid-cols-2 gap-3 content-start">
      {section(
        "Analysis sources",
        <>
          {Object.entries(scan.source_status ?? {}).map(([name, s]) => row(name, name, humanize(s.state, "Unrecorded")))}
          {(scan.sbom_tool?.attempts ?? []).map((a, i) =>
            row(`sbom-${i}`, `SBOM: ${a.scanner}`, a.ok ? "Succeeded" : "Failed", a.error)
          )}
          {Object.entries(scan.scanner_status ?? {}).map(([name, s]) =>
            row(name, name, humanize(s.status, "Unrecorded"), s.error || s.reason || (s.findings == null ? null : `${s.findings} finding(s)`))
          )}
        </>
      )}

      {section(
        "Errors and policy",
        <>
          {scan.errors?.length ? (
            scan.errors.map((e, i) => row(`err-${i}`, e.stage, "Failed", e.error))
          ) : (
            <p className={textMuted}>No stage reported an error.</p>
          )}
          {policy ? (
            <>
              {row("policy", `Policy: ${policy.policy}`, policy.passed ? "Passed" : "Failed", `${policy.blocking} blocking`)}
              {policy.violations.slice(0, 50).map((v, i) => row(`v-${i}`, v.rule_id, v.action, v.subject))}
              {policy.violations.length > 50 && (
                <p className={textMuted}>{policy.violations.length - 50} more in the consolidated export.</p>
              )}
            </>
          ) : (
            <p className={textMuted}>No policy result recorded.</p>
          )}
        </>
      )}

      {section(
        "Workflow stages",
        steps.length ? (
          steps.map((s) =>
            row(s.id, s.label, humanize(s.status), s.seconds != null ? `${s.seconds}s` : null)
          )
        ) : (
          <p className={textMuted}>No stage record stored for this scan.</p>
        )
      )}

      {section(
        "Environment",
        error ? (
          <p role="alert">{error}</p>
        ) : !info ? (
          <p className={textMuted}>Checking the environment...</p>
        ) : (
          <>
            {row("version", "StackParity", info.version, `Python ${info.python} on ${info.platform}`)}
            {row("builtin", "Built-in SBOM engine and scanners", "Available", info.builtin.scanners.map((s) => s.name).join(", "))}
            {info.tools.map((t) => row(t.key, t.label, t.available ? "Available" : "Not found", t.available ? t.purpose : t.fallback))}
            {info.plugins.map((p) => row(`plugin-${p.name}`, `Plugin: ${p.name}`, humanize(p.status), p.error))}
            {info.configuration_problems.map((p) => row(p, "Configuration", "Warning", p))}
          </>
        )
      )}

      {info && (
        <section className={`p-4 text-xs lg:col-span-2 overflow-x-auto ${glassCard}`}>
          <h3 className={`font-semibold uppercase tracking-wider mb-2 ${textSecondary}`}>Ecosystem capability matrix</h3>
          <table className="w-full text-left">
            <thead className={textMuted}>
              <tr>
                {Object.keys(info.ecosystems[0] ?? {}).map((k) => (
                  <th key={k} className="pr-3 py-1 font-medium">{humanize(k)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {info.ecosystems.map((eco) => (
                <tr key={String(eco.ecosystem)}>
                  {Object.entries(eco).map(([k, v]) => (
                    <td key={k} className="pr-3 py-0.5">{typeof v === "boolean" ? (v ? "yes" : "no") : v}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
