import { useMemo, useState } from "react";
import { Minus, Plus, RotateCcw, Search } from "lucide-react";
import { humanize, type ThemeTokens } from "../components/themeTokens";
import type { GraphNode, ScanResult } from "../types";
import { KpiCard } from "./OverviewPage";

export function GraphPage({ scan, tokens }: { scan: ScanResult; tokens: ThemeTokens }) {
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(40);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [dragging, setDragging] = useState<{ x: number; y: number } | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const nodes = scan.graph?.nodes ?? [];
  const rel = scan.graph?.relationships ?? {};
  const edges = scan.graph?.edges ?? [];
  const { tiers, vulnerable: vulnByNode } = scan.view.graph;

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return nodes.filter((n) => {
      if (!q) return true;
      return (n.label || n.id).toLowerCase().includes(q) || (n.ecosystem || "").toLowerCase().includes(q);
    });
  }, [nodes, query]);

  const activeNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) || nodes[0] || null,
    [nodes, selectedNodeId]
  );

  const activeConnections = useMemo(() => {
    if (!activeNode) return { upstream: [] as string[], downstream: [] as string[] };
    return {
      upstream: edges.filter((e) => e.target === activeNode.id).map((e) => e.source),
      downstream: edges.filter((e) => e.source === activeNode.id).map((e) => e.target),
    };
  }, [activeNode, edges]);

  // The first `limit` matches are drawn; selecting a node also draws its direct neighbours (lazy expansion).
  const layout = useMemo(() => {
    const visible = new Set(filtered.slice(0, limit).map((n) => n.id));
    if (selectedNodeId) {
      visible.add(selectedNodeId);
      for (const id of [...activeConnections.upstream, ...activeConnections.downstream]) visible.add(id);
    }
    const columns = { root: [] as GraphNode[], direct: [] as GraphNode[], other: [] as GraphNode[] };
    for (const n of nodes) if (visible.has(n.id)) columns[tiers[n.id] ?? "other"].push(n);
    const rows = Math.max(columns.root.length, columns.direct.length, columns.other.length);
    const height = Math.max(360, 30 + rows * 18);
    const pos = new Map<string, { x: number; y: number; tier: "root" | "direct" | "other"; node: GraphNode }>();
    ([["root", 85], ["direct", 320], ["other", 555]] as const).forEach(([tier, x]) => {
      const step = (height - 30) / (columns[tier].length + 1);
      columns[tier].forEach((node, idx) => pos.set(node.id, { x, y: 15 + step * (idx + 1), tier, node }));
    });
    return { pos, height, visibleEdges: edges.filter((e) => pos.has(e.source) && pos.has(e.target)) };
  }, [nodes, edges, tiers, filtered, limit, selectedNodeId, activeConnections]);

  const { isLight, glassCard, glassInput, textPrimary, textSecondary, textMuted } = tokens;

  return (
    <div className="h-full flex flex-col gap-3">
      <div className="shrink-0 grid grid-cols-2 md:grid-cols-4 gap-3">
        <KpiCard
          label="Graph Nodes"
          value={scan.view.counts.graph_nodes}
          accent={isLight ? "text-sky-600" : "text-sky-400"}
          tokens={tokens}
        />
        <KpiCard
          label="Dependency Edges"
          value={scan.view.counts.graph_edges}
          accent={isLight ? "text-indigo-600" : "text-indigo-400"}
          tokens={tokens}
        />
        <KpiCard
          label="Direct Packages"
          value={scan.view.graph.direct}
          accent={isLight ? "text-emerald-600" : "text-emerald-400"}
          tokens={tokens}
        />
        <KpiCard
          label="Other Components"
          value={scan.view.graph.other}
          accent={isLight ? "text-amber-600" : "text-amber-400"}
          tokens={tokens}
        />
      </div>

      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Interactive Topology Canvas */}
        <div className={`lg:col-span-8 flex flex-col overflow-hidden ${glassCard}`}>
          <div
            className={`px-4 py-2.5 border-b flex items-center justify-between shrink-0 ${
              isLight ? "border-slate-900/10" : "border-white/10"
            }`}
          >
            <div className="flex items-center gap-4 text-[11px]">
              <span className={`font-semibold uppercase tracking-wider ${textSecondary}`}>Topology View</span>
              <span className={textMuted}>{layout.pos.size} of {nodes.length} drawn</span>
              <span className={`flex items-center gap-1.5 ${textMuted}`}>
                <span className="w-2 h-2 rounded-full bg-blue-500" /> Root
              </span>
              <span className={`flex items-center gap-1.5 ${textMuted}`}>
                <span className="w-2 h-2 rounded-full bg-emerald-500" /> Direct
              </span>
              <span className={`flex items-center gap-1.5 ${textMuted}`}>
                <span className="w-2 h-2 rounded-full bg-amber-500" /> Other
              </span>
              <span className={`flex items-center gap-1.5 ${textMuted}`}>
                <span className="w-2 h-2 rounded-full bg-red-500" /> Vulnerable
              </span>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.15).toFixed(2))))}
                className={`p-1 rounded border ${
                  isLight ? "border-slate-900/10 hover:bg-slate-900/5" : "border-white/10 hover:bg-white/10"
                }`}
                aria-label="Zoom out"
              >
                <Minus className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setZoom(1);
                  setPan({ x: 0, y: 0 });
                }}
                className={`p-1 rounded border ${
                  isLight ? "border-slate-900/10 hover:bg-slate-900/5" : "border-white/10 hover:bg-white/10"
                }`}
                aria-label="Reset view"
              >
                <RotateCcw className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(6.0, Number((z + 0.15).toFixed(2))))}
                className={`p-1 rounded border ${
                  isLight ? "border-slate-900/10 hover:bg-slate-900/5" : "border-white/10 hover:bg-white/10"
                }`}
                aria-label="Zoom in"
              >
                <Plus className="w-3 h-3" />
              </button>
            </div>
          </div>

          {nodes.length === 0 ? (
            <div className={`flex-1 flex items-center justify-center text-xs ${textMuted}`}>
              No dependency graph nodes recorded for this scan.
            </div>
          ) : (
            <div
              className="flex-1 min-h-0 overflow-hidden cursor-grab active:cursor-grabbing"
              onMouseDown={(e) => setDragging({ x: e.clientX - pan.x, y: e.clientY - pan.y })}
              onMouseMove={(e) => dragging && setPan({ x: e.clientX - dragging.x, y: e.clientY - dragging.y })}
              onMouseUp={() => setDragging(null)}
              onMouseLeave={() => setDragging(null)}
            >
              <svg viewBox={`0 0 680 ${layout.height}`} className="w-full h-full select-none">
                <g transform={`translate(${pan.x + 340 * (1 - zoom)}, ${pan.y + (layout.height / 2) * (1 - zoom)}) scale(${zoom})`}>
                  {layout.visibleEdges.map((e, i) => {
                    const s = layout.pos.get(e.source);
                    const t = layout.pos.get(e.target);
                    if (!s || !t) return null;
                    const highlighted = activeNode && (e.source === activeNode.id || e.target === activeNode.id);
                    const mx = (s.x + t.x) / 2;
                    return (
                      <path
                        key={`${e.source}-${e.target}-${i}`}
                        d={`M ${s.x} ${s.y} C ${mx} ${s.y}, ${mx} ${t.y}, ${t.x} ${t.y}`}
                        fill="none"
                        stroke={
                          highlighted
                            ? "#3B82F6"
                            : isLight
                            ? "rgba(15, 23, 42, 0.16)"
                            : "rgba(255, 255, 255, 0.14)"
                        }
                        strokeWidth={highlighted ? 2 : 1}
                      />
                    );
                  })}

                  {Array.from(layout.pos.values()).map(({ x, y, tier, node }) => {
                    const label = node.label || node.id;
                    const isVuln = (vulnByNode[node.id] || 0) > 0;
                    const isSelected = activeNode?.id === node.id;
                    const fill = isVuln
                      ? "#EF4444"
                      : tier === "root"
                      ? "#3B82F6"
                      : tier === "direct"
                      ? "#10B981"
                      : "#F59E0B";
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${x}, ${y})`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          setSelectedNodeId(node.id);
                        }}
                        className="cursor-pointer"
                      >
                        <circle
                          r={isSelected ? 7.5 : 5.5}
                          fill={fill}
                          stroke={isSelected ? (isLight ? "#0F172A" : "#FFFFFF") : "none"}
                          strokeWidth={1.8}
                        />
                        <text
                          x={10}
                          y={3.5}
                          fontSize="10"
                          fontFamily="JetBrains Mono, monospace"
                          fill={isLight ? "#1E293B" : "#E2E8F0"}
                        >
                          {label.length > 18 ? `${label.slice(0, 17)}...` : label}
                        </text>
                      </g>
                    );
                  })}
                </g>
              </svg>
            </div>
          )}
        </div>

        {/* Node Inspector + Searchable List */}
        <div className={`lg:col-span-4 flex flex-col overflow-hidden ${glassCard}`}>
          <div className={`p-3 border-b shrink-0 ${isLight ? "border-slate-900/10" : "border-white/10"}`}>
            <div className="relative">
              <Search className={`w-3.5 h-3.5 absolute left-3 top-2.5 ${textMuted}`} />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search nodes..."
                className={`w-full pl-9 pr-3 py-1.5 ${glassInput}`}
              />
            </div>
          </div>

          {filtered.length > limit && <button onClick={() => setLimit(limit + 40)}>Show more nodes ({filtered.length - limit} remaining)</button>}
          {activeNode && (
            <div
              className={`p-3 border-b text-xs space-y-1.5 shrink-0 ${
                isLight ? "bg-slate-900/[0.02] border-slate-900/10" : "bg-white/[0.02] border-white/10"
              }`}
            >
              <div className={`font-mono font-semibold truncate ${textPrimary}`}>
                {activeNode.label || activeNode.id}
              </div>
              <div className={`flex items-center gap-2 text-[11px] ${textMuted}`}>
                <span>{humanize(activeNode.kind, "Component")}</span>
                <span>·</span>
                <span>{humanize(activeNode.ecosystem, "N/A")}</span>
                <span>·</span>
                <span className="font-mono">
                  {activeConnections.upstream.length} in / {activeConnections.downstream.length} out
                </span>
              </div>
            </div>
          )}

          <div
            className={`flex-1 min-h-0 overflow-y-auto no-scrollbar ${
              isLight ? "divide-y divide-slate-900/[0.07]" : "divide-y divide-white/[0.06]"
            }`}
          >
            {filtered.length === 0 ? (
              <div className={`p-6 text-center text-xs ${textMuted}`}>No matching nodes.</div>
            ) : (
              filtered.slice(0, limit).map((n) => {
                const relVals = Object.values(rel[n.id] || {});
                const selected = activeNode?.id === n.id;
                return (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => setSelectedNodeId(n.id)}
                    className={`w-full text-left px-3.5 py-2.5 text-xs flex items-center justify-between gap-2 transition-colors ${
                      selected
                        ? isLight
                          ? "bg-slate-900/10 text-slate-900"
                          : "bg-white/10 text-white"
                        : isLight
                        ? "hover:bg-slate-900/[0.04] text-slate-700"
                        : "hover:bg-white/[0.04] text-slate-300"
                    }`}
                  >
                    <span className="font-mono truncate">{n.label || n.id}</span>
                    <span className={`text-[10px] shrink-0 ${isLight ? "text-sky-600" : "text-sky-400"}`}>
                      {relVals.length ? humanize(relVals[0]) : n.kind === "root" ? "Root" : "Node"}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
