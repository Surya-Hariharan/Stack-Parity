"""Interactive graphs: Sigma.js/Graphology WebGL dependency explorer (uncapped) and vis-network agent-workflow graph.

Data is JSON-embedded with script-closing sequences escaped. Offline, a clear message replaces the canvas.
"""
from __future__ import annotations

import json

import streamlit as st

VIS_URL = "https://cdnjs.cloudflare.com/ajax/libs/vis-network/9.1.9/standalone/umd/vis-network.min.js"
GRAPHOLOGY_URL = "https://cdn.jsdelivr.net/npm/graphology@0.25.4/dist/graphology.umd.min.js"
SIGMA_URL = "https://cdn.jsdelivr.net/npm/sigma@2.4.0/build/sigma.min.js"

_CSS = """
<style>
*{box-sizing:border-box} body{margin:0;background:#0b1020;color:#cbd5e1;font:12px system-ui,Segoe UI,sans-serif}
#bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:8px 10px;border-bottom:1px solid #1e293b;background:#0f172a}
#bar input[type=text],#bar select{background:#0b1020;color:#e2e8f0;border:1px solid #334155;border-radius:5px;padding:4px 7px;font-size:12px}
button{background:#0b1020;color:#e2e8f0;border:1px solid #334155;border-radius:5px;padding:4px 9px;font-size:12px;cursor:pointer}
button.on{background:#2563eb;border-color:#2563eb;color:#fff} button:hover{border-color:#64748b}
#wrap{position:relative} #net{height:__H__px;width:100%;background:#0b1020} #side{position:absolute;top:8px;right:8px;width:290px;max-height:__H__px;overflow:auto;
background:#111a2ee6;border:1px solid #334155;border-radius:8px;padding:10px;font-size:12px;line-height:1.45;display:none;z-index:10}
#foot{display:flex;gap:14px;align-items:center;flex-wrap:wrap;padding:7px 10px;border-top:1px solid #1e293b;background:#0f172a;font-size:11px}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:4px;vertical-align:-1px}
.tag{font-size:11px;padding:1px 6px;border-radius:9px;border:1px solid #334155} code{color:#93c5fd}
.btn-sm{margin-top:6px;padding:3px 8px;font-size:11px;background:#1e293b;border-color:#475569}
</style>"""

_FALLBACK = "if(typeof vis==='undefined'){document.getElementById('net').innerHTML='<p style=\"padding:1rem\">vis-network could not be loaded (offline?). Use the other tabs.</p>';throw new Error('no vis');}"
_SIGMA_FALLBACK = "if(typeof graphology==='undefined'||typeof Sigma==='undefined'){document.getElementById('net').innerHTML='<p style=\"padding:1rem\">Sigma.js / Graphology WebGL could not be loaded (offline?). Use the Dependency Tree or Download Complete Graph.</p>';throw new Error('no sigma');}"

DEP_HTML = _CSS + """
<div id="bar">
 <input id="q" type="text" placeholder="Global search across ALL packages..." size="26">
 <span>View:</span><span id="filters"></span>
 <span>Budget:</span><input id="lim" type="range" min="1" max="1" value="1" style="width:110px"><b id="limv" style="color:#60a5fa">1</b><span id="limt"></span>
 <span>Layout:</span><select id="lay"><option value="radial">Layered Radial (0ms)</option><option value="tree">Hierarchical Depth</option><option value="force">Force Relaxation</option></select>
 <span style="flex:1"></span><span id="webgl-badge" class="tag" style="color:#34d399;border-color:#059669">WebGL Ready</span><button id="expand-all">Show All Nodes</button><button id="reset">Reset</button>
</div>
<div id="wrap"><div id="net"></div><div id="side"></div></div>
<div id="foot"><span><i class="dot" style="background:#2563eb"></i>Application Root</span><span><i class="dot" style="background:#059669"></i>Production Runtime</span>
 <span><i class="dot" style="background:#d97706"></i>Development Tool</span><span><i class="dot" style="background:#ef4444"></i>Impact / Selected</span>
 <span><i class="dot" style="background:#dc2626"></i>Vulnerable</span><b id="count"></b><span style="color:#64748b">Click: impact &amp; expand · Double-click: lazy-expand children · Scroll: zoom</span></div>
<script src="__GRAPHOLOGY_URL__"></script>
<script src="__SIGMA_URL__"></script>
<script>
__SIGMA_FALLBACK__
const D = __DATA__;
const SEV = {CRITICAL:'#dc2626',HIGH:'#f97316',MEDIUM:'#eab308',LOW:'#38bdf8',UNKNOWN:'#a78bfa'};
const COL = {root:'#2563eb',prod:'#059669',dev:'#d97706'};

// Build complete, uncapped Graphology graph in memory
const fullGraph = new graphology.DirectedGraph();
const byId = {};
const out = {}, inn = {};
D.nodes.forEach(n => {
  byId[n.id] = n;
  out[n.id] = [];
  inn[n.id] = [];
  const baseSize = n.kind === 'root' ? 11 : Math.min(3 + Math.log2(2 + (n.desc || 0)) * 1.1 + (n.vuln ? 2.5 : 0), 10);
  fullGraph.addNode(n.id, {
    label: n.label + (n.version ? '@' + n.version : ''),
    x: n.x || 0,
    y: n.y || 0,
    origX: n.x || 0,
    origY: n.y || 0,
    size: baseSize,
    color: n.vuln ? SEV[n.vuln] : COL[n.kind],
    hidden: true,
  });
});
D.edges.forEach(([u, v]) => {
  if (fullGraph.hasNode(u) && fullGraph.hasNode(v) && !fullGraph.hasEdge(u, v)) {
    fullGraph.addEdge(u, v, { size: (byId[u] && byId[u].kind === 'root') ? 1.4 : 0.7, color: '#334155', hidden: true });
    out[u].push(v);
    inn[v].push(u);
  }
});

const roots = D.nodes.filter(n => n.kind === 'root').map(n => n.id);
const pkgs = D.nodes.filter(n => n.kind !== 'root');
const rank = n => (n.vuln ? 1000 + ({CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1}[n.vuln]||0)*100 : 0) + (n.desc||0) + (n.parents||0)*2 + (n.direct ? 5 : 0);
const ranked = pkgs.slice().sort((a, b) => rank(b) - rank(a));
const nDirect = pkgs.filter(n => n.direct).length;
const nVuln = pkgs.filter(n => n.vuln).length;

let filter = 'priority';
let budget = Math.min(Math.max((D.initial_visible || []).length, 1), Math.max(pkgs.length, 1));
let selected = null;
let expanded = new Set(D.initial_visible || roots);
let query = '';
let layout = 'radial';
let selSet = new Set(), selEdges = new Set();

const FILTERS = [
  ['priority', 'Priority (' + (D.initial_visible || []).length + ')'],
  ['direct', 'Direct (' + nDirect + ')'],
  ['vuln', 'Vulnerable (' + nVuln + ')'],
  ['prod', 'Production'],
  ['all', 'All (' + pkgs.length + ')'],
];
const fb = document.getElementById('filters');
FILTERS.forEach(([k, t]) => {
  const b = document.createElement('button');
  b.textContent = t;
  b.dataset.k = k;
  b.onclick = () => {
    filter = k;
    if (k === 'all') budget = pkgs.length;
    document.getElementById('lim').value = budget;
    applyVisibility();
  };
  fb.appendChild(b);
});

const lim = document.getElementById('lim');
lim.max = Math.max(pkgs.length, 1);
lim.value = budget;

function chainToRoot(id, set) {
  let cur = id, guard = 0;
  while (cur && !set.has(cur) && guard++ < 80) {
    set.add(cur);
    const ps = inn[cur];
    if (!ps || !ps.length) break;
    cur = ps.slice().sort((a, b) => (byId[a] ? byId[a].depth : 999) - (byId[b] ? byId[b].depth : 999))[0];
  }
  if (cur) set.add(cur);
}

function computeVisible() {
  const vis = new Set(roots);
  if (query) {
    // Global search across ALL nodes in fullGraph (even if outside current budget)
    ranked.forEach(n => {
      const fullLabel = (n.label + '@' + n.version).toLowerCase();
      if (fullLabel.includes(query)) {
        chainToRoot(n.id, vis);
        (out[n.id] || []).slice(0, 15).forEach(c => vis.add(c));
      }
    });
    return vis;
  }
  if (filter === 'priority') {
    expanded.forEach(id => { if (byId[id]) vis.add(id); });
    return vis;
  }
  let pool = ranked;
  if (filter === 'direct') pool = ranked.filter(n => n.direct);
  else if (filter === 'vuln') pool = ranked.filter(n => n.vuln);
  else if (filter === 'prod') pool = ranked.filter(n => n.kind === 'prod');
  pool.slice(0, budget).forEach(n => chainToRoot(n.id, vis));
  return vis;
}

function applyLayout(mode) {
  layout = mode;
  if (mode === 'radial') {
    fullGraph.forEachNode((id, attr) => {
      fullGraph.setNodeAttribute(id, 'x', attr.origX);
      fullGraph.setNodeAttribute(id, 'y', attr.origY);
    });
  } else if (mode === 'tree') {
    const byD = {};
    D.nodes.forEach(n => { (byD[n.depth || 0] = byD[n.depth || 0] || []).push(n.id); });
    Object.keys(byD).forEach(d => {
      const arr = byD[d];
      const y = -Number(d) * 180;
      arr.forEach((id, i) => {
        const x = (i - (arr.length - 1) / 2) * 90;
        fullGraph.setNodeAttribute(id, 'x', x);
        fullGraph.setNodeAttribute(id, 'y', y);
      });
    });
  } else if (mode === 'force') {
    // Lightweight deterministic spring-repulsion pass over visible nodes (non-blocking)
    const visNodes = fullGraph.nodes().filter(id => !fullGraph.getNodeAttribute(id, 'hidden'));
    const limitPass = visNodes.slice(0, 1200);
    for (let iter = 0; iter < 15; iter++) {
      limitPass.forEach(u => {
        let fx = 0, fy = 0;
        const ux = fullGraph.getNodeAttribute(u, 'x'), uy = fullGraph.getNodeAttribute(u, 'y');
        (out[u] || []).forEach(v => {
          const vx = fullGraph.getNodeAttribute(v, 'x'), vy = fullGraph.getNodeAttribute(v, 'y');
          fx += (vx - ux) * 0.05; fy += (vy - uy) * 0.05;
        });
        (inn[u] || []).forEach(p => {
          const px = fullGraph.getNodeAttribute(p, 'x'), py = fullGraph.getNodeAttribute(p, 'y');
          fx += (px - ux) * 0.05; fy += (py - uy) * 0.05;
        });
        if (byId[u] && byId[u].kind !== 'root') {
          fullGraph.setNodeAttribute(u, 'x', ux + fx);
          fullGraph.setNodeAttribute(u, 'y', uy + fy);
        }
      });
    }
  }
}

const container = document.getElementById('net');
const renderer = new Sigma(fullGraph, container, {
  renderEdgeLabels: false,
  labelRenderedSizeThreshold: 6,
  labelColor: { color: '#e2e8f0' },
  defaultEdgeType: 'arrow',
  minCameraRatio: 0.02,
  maxCameraRatio: 12,
});

function applyVisibility() {
  const vis = computeVisible();
  fullGraph.forEachNode((id) => {
    const show = vis.has(id);
    fullGraph.setNodeAttribute(id, 'hidden', !show);
    const n = byId[id];
    const isSel = selected && (id === selected || selSet.has(id));
    fullGraph.setNodeAttribute(id, 'color', isSel ? '#ef4444' : (n.vuln ? SEV[n.vuln] : COL[n.kind]));
  });
  fullGraph.forEachEdge((eid, attr, u, v) => {
    const show = vis.has(u) && vis.has(v);
    fullGraph.setEdgeAttribute(eid, 'hidden', !show);
    const hot = selEdges.has(u + '>' + v);
    fullGraph.setEdgeAttribute(eid, 'color', hot ? '#ef4444' : ((byId[u] && byId[u].kind === 'root') ? '#b91c1c' : '#334155'));
    fullGraph.setEdgeAttribute(eid, 'size', hot ? 2.2 : ((byId[u] && byId[u].kind === 'root') ? 1.2 : 0.6));
  });
  const shownPkgs = [...vis].filter(id => byId[id] && byId[id].kind !== 'root').length;
  const shownDir = [...vis].filter(id => byId[id] && byId[id].direct).length;
  document.getElementById('count').textContent =
    'Showing ' + shownPkgs + ' of ' + D.total + ' packages (' + shownDir + ' direct, ' + (shownPkgs - shownDir) + ' transitive) • 0 truncated';
  document.getElementById('limv').textContent = budget;
  document.getElementById('limt').textContent = '/ ' + pkgs.length;
  [...fb.children].forEach(b => b.className = b.dataset.k === filter ? 'on' : '');
  renderer.refresh();
}

function ancestors(id) {
  const seen = new Set([id]), es = new Set(), st = [id];
  while (st.length) {
    const c = st.pop();
    (inn[c] || []).forEach(p => { es.add(p + '>' + c); if (!seen.has(p)) { seen.add(p); st.push(p); } });
  }
  return [seen, es];
}

function shortestPath(id) {
  let best = null;
  roots.forEach(r => {
    const prev = { [r]: null }, q = [r];
    let head = 0;
    while (head < q.length) {
      const c = q[head++];
      if (c === id) break;
      for (const x of (out[c] || [])) {
        if (!(x in prev)) { prev[x] = c; q.push(x); }
      }
    }
    if (id in prev) {
      const p = [];
      for (let c = id; c; c = prev[c]) p.unshift(byId[c].label);
      if (!best || p.length < best.length) best = p;
    }
  });
  return best || [];
}

function expandNeighbors(id) {
  expanded.add(id);
  (out[id] || []).forEach(c => expanded.add(c));
  (inn[id] || []).forEach(p => expanded.add(p));
  filter = 'priority';
  applyVisibility();
}

function selectNode(id) {
  selected = id;
  const [s, e] = ancestors(id);
  selSet = s; selEdges = e;
  applyVisibility();
  const n = byId[id], side = document.getElementById('side');
  side.style.display = 'block';
  const intro = [...s].filter(x => byId[x] && byId[x].direct && x !== id).map(x => byId[x].label).slice(0, 6);
  const childCount = (out[id] || []).length;
  side.innerHTML = '<b style="font-size:13px">Impact Analysis</b><br><b>' + n.label + '</b>' + (n.version ? '@' + n.version : '') +
    ' <span class="tag">' + (n.kind === 'root' ? 'root' : n.direct ? 'direct' : 'transitive') + '</span> ' +
    '<span class="tag">' + (n.kind === 'dev' ? 'dev' : n.kind === 'prod' ? 'prod' : 'root') + '</span><br>' +
    (n.vuln ? '<span class="tag" style="color:' + SEV[n.vuln] + ';border-color:' + SEV[n.vuln] + '">' + n.vuln + '</span> ' + n.ids.map(i => '<code>' + i + '</code>').join(' ') + (n.fix ? '<br>Fixed in: <b>' + n.fix + '</b>' : '') + '<br>' : '') +
    'Reached from <b>' + Math.max(s.size - 1, 0) + '</b> ancestor(s)' + (intro.length && !n.direct ? '<br>Introduced via: ' + intro.join(', ') : '') +
    '<br>Blast radius: <b>' + (n.desc || 0) + '</b> package(s) below<br>' +
    'Direct children: <b>' + childCount + '</b><br>' +
    (childCount > 0 ? '<button class="btn-sm" id="exp-btn">+ Expand ' + childCount + ' Children</button><br>' : '') +
    '<br>Shortest path:<br><code>' + shortestPath(id).join(' → ') + '</code>';
  const eb = document.getElementById('exp-btn');
  if (eb) eb.onclick = () => expandNeighbors(id);
}

renderer.on('clickNode', ({ node }) => selectNode(node));
renderer.on('doubleClickNode', ({ node }) => { expandNeighbors(node); selectNode(node); });

document.getElementById('expand-all').onclick = () => {
  filter = 'all';
  budget = pkgs.length;
  lim.value = budget;
  applyVisibility();
};
document.getElementById('reset').onclick = () => {
  selected = null; selSet = new Set(); selEdges = new Set();
  query = ''; document.getElementById('q').value = '';
  document.getElementById('side').style.display = 'none';
  applyVisibility();
  renderer.getCamera().animatedReset();
};
document.getElementById('lay').onchange = e => { applyLayout(e.target.value); applyVisibility(); renderer.getCamera().animatedReset(); };
lim.oninput = e => { budget = +e.target.value; if (filter === 'priority') filter = 'all'; applyVisibility(); };
document.getElementById('q').oninput = e => {
  query = e.target.value.trim().toLowerCase();
  applyVisibility();
  if (query.length > 1) {
    const m = ranked.find(n => (n.label + '@' + n.version).toLowerCase().includes(query));
    if (m && fullGraph.hasNode(m.id)) {
      const pos = renderer.getNodeDisplayData(m.id);
      if (pos) renderer.getCamera().animate({ x: pos.x, y: pos.y, ratio: 0.3 }, { duration: 300 });
    }
  }
};

applyVisibility();
</script>"""

FLOW_HTML = _CSS + """
<div id="wrap"><div id="net"></div><div id="side" style="display:block"><b>Click an agent</b><br>to see its role, tools and outputs.</div></div>
<div id="foot">__LEGEND__<span style="color:#64748b">Arrows show data flow between agents · Detect branches run in parallel and join at Risk · SBOM may run a second pass when quality is low</span></div>
<script src="__URL__"></script>
<script>
__FALLBACK__
const D = __DATA__;
const nodes = new vis.DataSet(D.nodes.map(n => ({id:n.id, label:n.label, shape:'box', margin:9, color:{background:D.colors[n.phase], border:'#0b1020'}, font:{color:'#fff', size:13, bold:true}, widthConstraint:{minimum:100}})));
const edges = new vis.DataSet(D.edges.map(e => ({from:e[0], to:e[1], dashes:!!e[2], arrows:'to', color:{color:'#64748b'}})));
const net = new vis.Network(document.getElementById('net'), {nodes, edges}, {layout:{hierarchical:{enabled:true, direction:'LR', sortMethod:'directed', levelSeparation:130, nodeSpacing:40}}, physics:false, interaction:{dragNodes:false, hover:true}});
net.on('click', p => {if (!p.nodes.length) return; const n = D.nodes.find(x => x.id === p.nodes[0]);
  document.getElementById('side').innerHTML = '<b style="font-size:13px">' + n.label + '</b> <span class="tag" style="border-color:' + D.colors[n.phase] + '">' + n.phase + '</span><br>' + n.role +
    (n.steps.length ? '<br><br><b>Steps</b><br>' + n.steps.map(s => '• ' + s).join('<br>') : '') + (n.ai ? '<br><br><span class="tag">can use optional LLM (grounded)</span>' : '') + (n.approval ? '<br><span class="tag">human approval point</span>' : '');});
net.once('afterDrawing', () => net.fit());
</script>"""


def _embed(html: str, height: int, alt: str) -> None:
    html = (
        html.replace("__H__", str(height))
        .replace("__URL__", VIS_URL)
        .replace("__GRAPHOLOGY_URL__", GRAPHOLOGY_URL)
        .replace("__SIGMA_URL__", SIGMA_URL)
        .replace("__FALLBACK__", _FALLBACK)
        .replace("__SIGMA_FALLBACK__", _SIGMA_FALLBACK)
    )
    if hasattr(st, "iframe"):
        st.iframe(html, height=height + 90, alt=alt)
    else:
        import streamlit.components.v1 as components
        components.html(html, height=height + 90, scrolling=False)


def _json(obj: dict) -> str:
    return json.dumps(obj).replace("</", "<\\/")


def render_dependency_graph(payload: dict, height: int = 620) -> None:
    _embed(DEP_HTML.replace("__DATA__", _json(payload)), height, "Interactive WebGL dependency graph")


def render_workflow_graph(payload: dict, height: int = 460) -> None:
    legend = "".join(f"<span><i class='dot' style='background:{c}'></i>{p}</span>" for p, c in payload["colors"].items())
    _embed(FLOW_HTML.replace("__LEGEND__", legend).replace("__DATA__", _json(payload)), height, "Agent workflow graph")
