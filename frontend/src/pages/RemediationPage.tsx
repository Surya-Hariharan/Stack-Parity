import { useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { AutoPrRow, LockfileResult, RemediationAction, RemediationCandidate, RemediationOptions, ScanResult } from "../types";
import { KpiCard } from "./OverviewPage";

type Decision = "approved" | "rejected" | "skipped" | "pending_review";
type RunResult = { ok: boolean; data: Record<string, unknown> };

const SEV_ORDER: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

export function RemediationPage({
  scan,
  tokens,
  onDecision,
  onRun,
}: {
  scan: ScanResult;
  tokens: ThemeTokens;
  /** Resolves to null on success, otherwise the backend's error message. */
  onDecision: (itemId: string, decision: Decision, reason?: string, choice?: string) => Promise<string | null>;
  onRun: (action: RemediationAction, options: RemediationOptions) => Promise<RunResult>;
}) {
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [runTests, setRunTests] = useState(false);
  // on by default: a pull request whose lockfile does not match its manifest is not published
  const [lockfiles, setLockfiles] = useState(true);
  const [autoRows, setAutoRows] = useState<AutoPrRow[] | null>(null);
  const [allowNetwork, setAllowNetwork] = useState(false);
  const [lastRun, setLastRun] = useState<Record<string, unknown> | null>(null);
  const offlineScan = scan.execution_policy?.mode === "offline";

  const items: RemediationCandidate[] = scan.remediation_lifecycle ?? [];
  const savedRuns = Object.entries(scan.remediation_runs ?? {});
  const { isLight, glassCard, glassInput, textPrimary, textSecondary, textMuted } = tokens;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = q
      ? items.filter((c) => [c.id, c.title, c.severity, c.status.state, c.kind].some((v) => v.toLowerCase().includes(q)))
      : items;
    return [...list].sort((a, b) => Number(a.manual) - Number(b.manual) || (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  }, [items, query]);
  const active = filtered.find((x) => x.id === selectedId) || filtered[0] || null;

  const count = (pred: (c: RemediationCandidate) => boolean) => items.filter(pred).length;
  const approvedCount = count((c) => ["approved", "applied_in_isolation", "validation_passed", "ready_for_pr"].includes(c.status.state));

  const decide = async (c: RemediationCandidate, decision: Decision, choice?: string) => {
    setBusy(c.id);
    setFeedback(null);
    try {
      const failure = await onDecision(c.id, decision, undefined, choice);
      setFeedback(failure ? `${c.id}: ${failure}` : `${c.id} is now ${humanize(decision)}. Only this change was affected.`);
    } finally {
      setBusy(null);
    }
  };

  const lastLocks = (lastRun?.lockfiles as LockfileResult[] | undefined) ?? [];
  const lastGenerated = (lastRun?.generated as string[] | undefined) ?? [];
  const lastConsistent = lastRun?.lock_consistent !== false;
  const canApply = !!lastRun && typeof lastRun.diff_sha256 === "string" && lastRun.validation_status !== "failed" && !lastRun.applied;

  const run = async (action: Exclude<RemediationAction, "auto_publish">) => {
    const options: RemediationOptions = { run_tests: runTests, lockfiles, allow_network: offlineScan && allowNetwork };
    if (action === "publish") {
      const stale = lastConsistent ? "" : "\n\nA lockfile will NOT match its manifest (see the validation result).";
      if (!window.confirm(`Push a branch with the ${approvedCount} approved change(s) and open a pull request? It will not be merged.${stale}`)) return;
      options.allow_stale_lockfile = !lastConsistent;
    }
    if (action === "apply") {
      if (!canApply) return;
      const files = (lastRun?.files as string[] | undefined) ?? [];
      const extra = lastGenerated.length ? `\n\nThis includes regenerated lockfile(s) that were not in the reviewed per-candidate diffs: ${lastGenerated.join(", ")}.` : "";
      const stale = lastConsistent ? "" : "\n\nA lockfile will NOT match its manifest afterwards; run the command shown in the validation result.";
      if (!window.confirm(`Write the validated diff into your checkout (${files.join(", ")})? The files stay uncommitted.${extra}${stale}`)) return;
      Object.assign(options, { expected_diff_sha256: String(lastRun?.diff_sha256), include_lockfiles: lastGenerated.length > 0, allow_stale_lockfile: !lastConsistent });
    }
    setBusy(action);
    setFeedback({ validate: "Validating in an isolated Git worktree...", publish: "Validating and publishing...", apply: "Re-validating and applying..." }[action]);
    try {
      const { ok, data } = await onRun(action, options);
      setLastRun(ok || data.diff_sha256 ? data : null);
      const applied = data.applied as string[] | undefined;
      setFeedback(!ok ? String(data.error)
        : applied ? `Applied to your checkout: ${applied.join(", ")} (uncommitted; review with git diff)`
        : data.pr_url ? `${data.reused_pr ? "Already open" : "Pull request created"}: ${data.pr_url}`
        : data.error ? String(data.error)
        : `Validation: ${data.validation_status} (tests ${data.tests})`);
    } finally {
      setBusy(null);
    }
  };

  const autoPublish = async () => {
    if (!window.confirm("Approve the low-risk, what-if-verified upgrades (patch/minor versions only) and open one pull request per package?"
      + "\n\nMajor upgrades, pins and High/Critical items stay in review. Pull requests are never merged automatically.")) return;
    setBusy("auto_publish");
    setFeedback("Approving low-risk upgrades and validating each in its own worktree... this can take a few minutes.");
    try {
      const { ok, data } = await onRun("auto_publish", { run_tests: runTests, allow_network: offlineScan && allowNetwork });
      const rows = (data.rows as AutoPrRow[] | undefined) ?? [];
      setAutoRows(rows.length ? rows : null);
      const review = rows.filter((r) => r.status === "needs_review").length;
      setFeedback(!ok ? String(data.error)
        : `${data.opened} pull request(s) opened, ${data.reused} already open, ${data.failed} failed, ${review} left for manual review.`);
    } finally {
      setBusy(null);
    }
  };

  const download = (name: string, text: string) => {
    const url = URL.createObjectURL(new Blob([text], { type: "text/x-diff;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const stateColor = (state: string) =>
    ["approved", "validation_passed", "ready_for_pr", "pr_created", "applied"].includes(state)
      ? isLight ? "text-emerald-600" : "text-emerald-400"
      : ["rejected", "validation_failed"].includes(state)
      ? isLight ? "text-red-600" : "text-red-400"
      : state === "pending_review" ? (isLight ? "text-amber-600" : "text-amber-400") : textMuted;
  const btn = `px-3 py-1.5 rounded-md text-xs font-medium border transition-colors disabled:opacity-50 ${
    isLight ? "bg-slate-100 text-slate-800 hover:bg-slate-200 border-slate-300" : "bg-white/[0.06] text-slate-200 hover:bg-white/10 border-white/10"}`;
  const validation = active?.status.detail?.validation;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className="shrink-0 grid grid-cols-2 md:grid-cols-5 gap-3">
        <KpiCard label="Candidates" value={items.length} accent={textPrimary} tokens={tokens} />
        <KpiCard label="With exact change" value={count((c) => !c.manual)} accent={isLight ? "text-sky-600" : "text-sky-400"} tokens={tokens} />
        <KpiCard label="Approved" value={approvedCount} accent={isLight ? "text-emerald-600" : "text-emerald-400"} tokens={tokens} />
        <KpiCard label="Applied to checkout" value={count((c) => c.status.state === "applied")} accent={textPrimary} tokens={tokens} />
        <KpiCard label="Pull requests" value={count((c) => c.status.state === "pr_created")} accent={textPrimary} tokens={tokens} />
      </div>

      {savedRuns.length > 0 && (
        <details className={`shrink-0 p-3 text-xs ${glassCard} ${textSecondary}`}>
          <summary className="cursor-pointer">Saved validation results ({savedRuns.length})</summary>
          <ul className="mt-2 space-y-1">
            {savedRuns.map(([ids, result]) => (
              <li key={ids}>
                {ids.split(",").join(", ")} · {humanize(result.status)} · tests {humanize(result.tests)}
                {result.error ? ` · ${result.error}` : ""}
              </li>
            ))}
          </ul>
        </details>
      )}

      <div className={`shrink-0 p-3 flex flex-wrap items-center gap-3 text-xs ${glassCard}`}>
        <span className={textSecondary}>
          {approvedCount} approved change(s). Validation runs in a temporary Git worktree; your checkout is not modified.
        </span>
        <label className={`flex items-center gap-1 ${textSecondary}`}>
          <input type="checkbox" checked={runTests} onChange={(e) => setRunTests(e.target.checked)} /> Run tests in a container
        </label>
        <label className={`flex items-center gap-1 ${textSecondary}`}>
          <input type="checkbox" checked={lockfiles} onChange={(e) => setLockfiles(e.target.checked)} /> Regenerate lockfiles (no package scripts)
        </label>
        {offlineScan && (
          <label className={`flex items-center gap-1 ${isLight ? "text-amber-700" : "text-amber-400"}`}
            title={`This scan ran offline (${scan.execution_policy?.origin}). Validation stays offline unless you allow network access.`}>
            <input type="checkbox" checked={allowNetwork} onChange={(e) => setAllowNetwork(e.target.checked)} /> Allow network for this step
          </label>
        )}
        <button type="button" className={btn} disabled={!approvedCount || busy !== null} onClick={() => run("validate")}>
          {busy === "validate" ? "Validating..." : "Validate approved"}
        </button>
        <button type="button" className={btn} disabled={!canApply || busy !== null} onClick={() => run("apply")}
          title="Writes the validated diff shown below into your checkout, after a confirmation">
          {busy === "apply" ? "Applying..." : "Apply to working tree"}
        </button>
        <button type="button" className={btn} disabled={!approvedCount || busy !== null || (offlineScan && !allowNetwork)} onClick={() => run("publish")}
          title={offlineScan && !allowNetwork ? "This scan ran offline: allow network access to publish" : undefined}>
          {busy === "publish" ? "Publishing..." : "Open pull request"}
        </button>
        <button type="button" className={btn} disabled={!count((c) => !c.manual) || busy !== null || (offlineScan && !allowNetwork)} onClick={autoPublish}
          title="Approves only patch/minor upgrades the what-if check proved, then opens one validated pull request per package">
          {busy === "auto_publish" ? "Opening pull requests..." : "Auto-PR low-risk fixes"}
        </button>
        {typeof lastRun?.diff === "string" && lastRun.diff && (
          <button type="button" className={btn} onClick={() => download(`${scan.repo.scan_id}-approved.patch`, String(lastRun.diff))}>
            <Download className="w-3.5 h-3.5 inline" /> Validated patch
          </button>
        )}
      </div>

      {feedback && (
        <div role="status" className={`shrink-0 text-xs px-3 py-2 rounded-lg border ${isLight ? "bg-blue-50 text-blue-800 border-blue-200" : "bg-blue-500/10 text-blue-300 border-blue-500/25"}`}>
          {feedback}
        </div>
      )}
      {autoRows && (
        <div className={`shrink-0 p-3 text-[11px] space-y-1 max-h-48 overflow-auto ${glassCard}`}>
          <div className={`font-medium ${textPrimary}`}>Automatic remediation (one change per pull request)</div>
          {autoRows.map((r) => (
            <div key={r.id} className={["opened", "reused"].includes(r.status) ? (isLight ? "text-emerald-700" : "text-emerald-400")
              : r.status === "failed" ? (isLight ? "text-red-700" : "text-red-400") : textSecondary}>
              <b>{r.id}</b> {r.change || r.title} · {humanize(r.status)}
              {r.pr_url ? <> · <a className="underline" href={r.pr_url} target="_blank" rel="noreferrer noopener">{r.pr_url}</a></> : null}
              {r.reason ? ` · ${r.reason}` : ""}
            </div>
          ))}
        </div>
      )}
      {lastRun && (lastLocks.length > 0 || (lastRun.policy as { mode?: string } | undefined)?.mode === "offline") && (
        <div className={`shrink-0 p-3 text-[11px] space-y-1 ${glassCard}`}>
          {(lastRun.policy as { mode?: string; origin?: string } | undefined)?.mode === "offline" && (
            <div className={textSecondary}>Network: offline ({String((lastRun.policy as { origin?: string }).origin)}). Steps that need it are reported as unverified, not as passed.</div>
          )}
          {lastLocks.map((l) => (
            <div key={l.lockfile} className={l.consistent ? textSecondary : isLight ? "text-amber-700" : "text-amber-400"}>
              <b>{l.lockfile}</b> ({l.adapter}): {l.status}{l.consistent ? ", verified consistent with the manifest" : `, not consistent: ${l.command}`} · {l.detail}
            </div>
          ))}
        </div>
      )}

      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className={`lg:col-span-5 flex flex-col overflow-hidden ${glassCard}`}>
          <div className={`p-3 border-b shrink-0 ${isLight ? "border-slate-900/10" : "border-white/10"}`}>
            <div className="relative">
              <Search className={`w-3.5 h-3.5 absolute left-3 top-2.5 ${textMuted}`} />
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by ID, title, severity or state..."
                className={`w-full pl-9 pr-3 py-1.5 ${glassInput}`} />
            </div>
          </div>
          <div className={`flex-1 min-h-0 overflow-y-auto no-scrollbar ${isLight ? "divide-y divide-slate-900/[0.07]" : "divide-y divide-white/[0.06]"}`}>
            {filtered.length === 0 ? (
              <div className={`p-6 text-center text-xs ${textMuted}`}>
                {items.length ? "No candidate matches the filter." : "No remediation candidates for this scan."}
              </div>
            ) : (
              filtered.map((c) => (
                <button key={c.id} type="button" onClick={() => setSelectedId(c.id)}
                  className={`w-full text-left px-4 py-3 text-xs space-y-1 ${active?.id === c.id ? (isLight ? "bg-slate-900/10" : "bg-white/10") : ""}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className={`font-medium truncate ${textPrimary}`}>{c.title}</span>
                    <span className={`text-[10px] font-medium shrink-0 ${stateColor(c.status.state)}`}>{humanize(c.status.state)}</span>
                  </div>
                  <div className={`text-[11px] font-mono ${textMuted}`}>
                    {c.id} · {c.severity} · {c.manual && c.status.state !== "applied" ? "manual recommendation" : c.kind}
                  </div>
                </button>
              ))
            )}
          </div>
        </div>

        <div className={`lg:col-span-7 p-5 flex flex-col overflow-y-auto no-scrollbar ${glassCard}`}>
          {!active ? (
            <div className={`flex-1 flex items-center justify-center text-xs ${textMuted}`}>Select a candidate to review it.</div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className={`font-mono ${textMuted}`}>{active.id} · {active.severity} · confidence {active.confidence}</div>
                  <h3 className={`text-base font-semibold ${textPrimary}`}>{active.title}</h3>
                  <div className={stateColor(active.status.state)}>
                    {humanize(active.status.state)}
                    {active.status.actor ? ` by ${active.status.actor}` : ""}
                    {active.status.reason ? ` · ${active.status.reason}` : ""}
                  </div>
                </div>
                {!active.manual && !["pr_created", "applied"].includes(active.status.state) && (
                  <div className="flex flex-wrap gap-2">
                    <button type="button" className={btn} disabled={busy !== null || !!active.stale_reason} onClick={() => decide(active, "approved")}>Approve</button>
                    <button type="button" className={btn} disabled={busy !== null} onClick={() => decide(active, "rejected")}>Reject</button>
                    <button type="button" className={btn} disabled={busy !== null} onClick={() => decide(active, "skipped")}>Skip</button>
                  </div>
                )}
                {active.manual && active.status.state !== "applied" && (
                  <button type="button" className={btn} disabled={busy !== null} onClick={() => decide(active, "skipped")}>Acknowledge</button>
                )}
              </div>

              {active.stale_reason && <p className={isLight ? "text-amber-700" : "text-amber-400"}>{active.stale_reason}</p>}
              {active.status.stale && <p className={isLight ? "text-amber-700" : "text-amber-400"}>{active.status.reason}</p>}
              <p className={textSecondary}><b>Why:</b> {active.rationale}</p>
              {active.compatibility && <p className={textSecondary}><b>Behavioural change / compatibility risk:</b> {active.compatibility}</p>}
              {!active.manual && active.applicability && <p className={textSecondary}><b>Applies because:</b> {active.applicability}</p>}
              {!active.manual && active.validation_requirements && <p className={textSecondary}><b>Check after applying:</b> {active.validation_requirements}</p>}
              {active.manual && active.status.state !== "applied" && <p className={textSecondary}><b>Manual recommendation:</b> {active.recommendation}</p>}
              {active.lock_note && <p className={textSecondary}><b>Lockfile:</b> {active.lock_note}</p>}
              <p className={textSecondary}>
                <b>Affected:</b> {active.targets.map((t) => (t.line ? `${t.path}:${t.line}` : t.path)).join(", ") || "-"} · <b>Findings:</b> {active.finding_ids.join(", ")}
              </p>
              {active.changes.map((ch) => (
                <p key={ch.package} className={textSecondary}>{ch.package}: {ch.from ?? "?"} → {ch.to} ({ch.kind ?? "bump"})</p>
              ))}

              {active.alternatives.some((a) => a.patch) && active.alternatives.length > 1 && (
                <label className={`block ${textSecondary}`}>
                  Fix to apply:{" "}
                  <select className={glassInput} value={active.choice ?? ""} disabled={busy !== null}
                    onChange={(e) => decide(active, "pending_review", e.target.value)}>
                    {active.alternatives.map((a) => (
                      <option key={a.key} value={a.key}>{a.title}</option>
                    ))}
                  </select>
                </label>
              )}

              <div>
                <div className={`font-semibold mb-1 ${textSecondary}`}>Evidence</div>
                <ul className={`space-y-0.5 font-mono text-[11px] ${textMuted}`}>
                  {active.evidence.slice(0, 20).map((e, i) => (
                    <li key={i}>
                      {String(e.id ?? "")} {e.package ? `${e.package} ${e.installed ?? ""} → fixed ${e.fixed ?? "-"}` : `${e.file ?? ""}:${e.line ?? ""}`} {String(e.severity ?? e.classification ?? "")}
                      {e.snippet ? ` · ${String(e.snippet).trim().slice(0, 120)}` : ""}
                    </li>
                  ))}
                </ul>
              </div>

              {validation && (
                <p className={textSecondary}>
                  <b>Validation:</b> {humanize(validation.status)} · tests {validation.tests}
                  {validation.tests_detail ? ` (${validation.tests_detail})` : ""}{validation.error ? ` · ${validation.error}` : ""}
                </p>
              )}
              {(active.status.detail?.pr_url || validation?.pr_url) && (
                <p><a className="underline" href={String(active.status.detail?.pr_url || validation?.pr_url)} target="_blank" rel="noreferrer">Pull request</a></p>
              )}

              {active.diff ? (
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <span className={`font-semibold ${textSecondary}`}>Exact change</span>
                    <button type="button" className={btn} onClick={() => download(`${active.id}.patch`, active.diff)}>
                      <Download className="w-3.5 h-3.5 inline" /> Patch
                    </button>
                  </div>
                  <pre className={`border rounded-lg p-3 text-[11px] font-mono overflow-x-auto ${isLight ? "bg-slate-900 border-slate-900/15" : "bg-slate-950/75 border-white/10"}`}>
                    {active.diff.split("\n").map((line, i) => (
                      <div key={i} className={line.startsWith("+") && !line.startsWith("+++") ? "text-emerald-300" : line.startsWith("-") && !line.startsWith("---") ? "text-red-300" : "text-slate-300"}>
                        {line || " "}
                      </div>
                    ))}
                  </pre>
                </div>
              ) : (
                <p className={textMuted}>No automatic change is available for this finding.</p>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
