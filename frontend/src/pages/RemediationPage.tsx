import { useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import { PriorityBadge } from "../components/Badges";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { ScanResult } from "../types";
import { KpiCard } from "./OverviewPage";

export function RemediationPage({
  scan,
  tokens,
  onDecision,
}: {
  scan: ScanResult;
  tokens: ThemeTokens;
  /** Resolves to null on success, otherwise the backend's error message. */
  onDecision: (itemId: string, decision: "approved" | "rejected" | "needs_review") => Promise<string | null>;
}) {
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const items = scan.remediation?.items ?? [];
  const approvals = scan.approvals ?? {};
  const totals = scan.view.remediation;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.priority.toLowerCase().includes(q) ||
        item.action.toLowerCase().includes(q)
    );
  }, [items, query]);

  const active = useMemo(
    () => filtered.find((x) => x.id === selectedId) || filtered[0] || null,
    [filtered, selectedId]
  );

  const downloadPatch = (id: string, diff: string) => {
    const blob = new Blob([diff], { type: "text/x-diff;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${id}.patch`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setFeedback(`Requested download of ${id}.patch`);
  };

  const triggerDecision = async (id: string, decision: "approved" | "rejected") => {
    setBusyId(id);
    setFeedback(null);
    try {
      const failure = await onDecision(id, decision);
      setFeedback(failure ? `Failed to update ${id}: ${failure}` : `Proposal ${id} marked as ${decision === "approved" ? "Approved" : "Ignored"}.`);
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setBusyId(null);
    }
  };

  const { isLight, glassCard, glassInput, textPrimary, textSecondary, textMuted } = tokens;
  const activeApproval = active?.fingerprint ? approvals[active.fingerprint] : undefined;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className="shrink-0 grid grid-cols-2 md:grid-cols-4 gap-3">
        <KpiCard label="Total Proposals" value={totals.total} accent={textPrimary} tokens={tokens} />
        <KpiCard
          label="Critical / High (P0-P1)"
          value={totals.high_priority}
          accent={isLight ? "text-orange-600" : "text-orange-400"}
          tokens={tokens}
        />
        <KpiCard
          label="Approved"
          value={totals.approved}
          accent={isLight ? "text-emerald-600" : "text-emerald-400"}
          tokens={tokens}
        />
        <KpiCard
          label="With Auto Patch"
          value={totals.with_patch}
          accent={isLight ? "text-sky-600" : "text-sky-400"}
          tokens={tokens}
        />
      </div>

      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left Proposal List */}
        <div className={`lg:col-span-5 flex flex-col overflow-hidden ${glassCard}`}>
          <div className={`p-3 border-b shrink-0 ${isLight ? "border-slate-900/10" : "border-white/10"}`}>
            <div className="relative">
              <Search className={`w-3.5 h-3.5 absolute left-3 top-2.5 ${textMuted}`} />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter remediation proposals..."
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
                No remediation proposals generated for this scan.
              </div>
            ) : (
              filtered.map((item) => {
                const isSel = active?.id === item.id;
                const ap = item.fingerprint ? approvals[item.fingerprint] : undefined;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedId(item.id)}
                    className={`w-full text-left px-4 py-3 text-xs space-y-1.5 transition-colors ${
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
                      <div className="flex items-center gap-2 min-w-0">
                        <PriorityBadge priority={item.priority} light={isLight} />
                        <span className={`font-medium truncate ${textPrimary}`}>{item.title}</span>
                      </div>
                      {ap && (
                        <span
                          className={`text-[10px] font-medium shrink-0 ${
                            ap.state === "approved"
                              ? isLight
                                ? "text-emerald-600"
                                : "text-emerald-400"
                              : textMuted
                          }`}
                        >
                          {humanize(ap.state)}
                        </span>
                      )}
                    </div>
                    <div className={`text-[11px] font-mono ${textMuted}`}>
                      {humanize(item.action)} · fixes {item.what_if?.fixed?.length ?? item.finding_ids?.length ?? 0}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Proposal Detail + Patch */}
        <div className={`lg:col-span-7 p-5 flex flex-col overflow-y-auto no-scrollbar ${glassCard}`}>
          {!active ? (
            <div className={`flex-1 flex items-center justify-center text-xs ${textMuted}`}>
              Select a remediation proposal to review and approve.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <PriorityBadge priority={active.priority} light={isLight} />
                    <span className={`text-[11px] font-mono ${textMuted}`}>{active.id}</span>
                    {activeApproval && (
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-medium border ${
                          activeApproval.state === "approved"
                            ? isLight
                              ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                              : "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                            : isLight
                            ? "bg-slate-100 text-slate-700 border-slate-300"
                            : "bg-white/10 text-slate-300 border-white/15"
                        }`}
                      >
                        {humanize(activeApproval.state)}
                      </span>
                    )}
                  </div>
                  <h3 className={`text-base font-semibold ${textPrimary}`}>{active.title}</h3>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busyId === active.id}
                    onClick={() => triggerDecision(active.id, "approved")}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium border transition-colors disabled:opacity-50 ${
                      isLight
                        ? "bg-emerald-50 text-emerald-700 hover:bg-emerald-100 border-emerald-200"
                        : "bg-emerald-500/15 text-emerald-400 hover:bg-emerald-500/25 border-emerald-500/30"
                    }`}
                  >
                    {busyId === active.id ? "Saving..." : "Approve"}
                  </button>
                  <button
                    type="button"
                    disabled={busyId === active.id}
                    onClick={() => triggerDecision(active.id, "rejected")}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium border transition-colors disabled:opacity-50 ${
                      isLight
                        ? "bg-slate-100 text-slate-700 hover:bg-slate-200 border-slate-300"
                        : "bg-white/[0.06] text-slate-300 hover:bg-white/10 border-white/10"
                    }`}
                  >
                    Ignore
                  </button>
                  {active.patch?.diff && (
                    <button
                      type="button"
                      onClick={() => downloadPatch(active.id, active.patch!.diff!)}
                      className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-xs font-medium border transition-colors ${
                        isLight
                          ? "bg-blue-50 text-blue-700 hover:bg-blue-100 border-blue-200"
                          : "bg-blue-500/15 text-blue-400 hover:bg-blue-500/25 border-blue-500/30"
                      }`}
                    >
                      <Download className="w-3.5 h-3.5" /> Patch
                    </button>
                  )}
                </div>
              </div>

              {feedback && (
                <div
                  className={`text-xs px-3 py-2 rounded-lg border ${
                    isLight
                      ? "bg-blue-50 text-blue-800 border-blue-200"
                      : "bg-blue-500/10 text-blue-300 border-blue-500/25"
                  }`}
                >
                  {feedback}
                </div>
              )}

              {active.rationale && (
                <div>
                  <div className={`text-xs font-semibold mb-1 ${textSecondary}`}>Rationale</div>
                  <p className={`text-xs leading-relaxed ${textSecondary}`}>{active.rationale}</p>
                </div>
              )}

              <a className="text-xs underline" href={`/api/scans/${encodeURIComponent(scan.repo.scan_id)}/remediation/${encodeURIComponent(active.id)}/preview`}>Download pull request draft</a>
              <p className="text-xs">Publish from the CLI with <code>stackparity pr {scan.repo.scan_id} --id {active.id}</code></p>
              {scan.remediation_runs?.[active.id] && <p className="text-xs">Worktree validation · {scan.remediation_runs[active.id].status} · Tests {scan.remediation_runs[active.id].tests} {scan.remediation_runs[active.id].pr_url}</p>}
              {Object.values(active.validation?.matrix || {}).map(check => <p key={check.name} className="text-xs">{check.name} · {check.passed == null ? "Unverified" : check.passed ? "Passed" : "Failed"} · {check.details}</p>)}
              {active.patch?.diff && (
                <div>
                  <div className={`text-xs font-semibold mb-1.5 ${textSecondary}`}>Patch Diff</div>
                  <pre
                    className={`border rounded-lg p-3 text-[11px] font-mono overflow-x-auto no-scrollbar ${
                      isLight
                        ? "bg-slate-900 text-emerald-300 border-slate-900/15"
                        : "bg-slate-950/75 text-emerald-300 border-white/10"
                    }`}
                  >
                    {active.patch.diff}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
