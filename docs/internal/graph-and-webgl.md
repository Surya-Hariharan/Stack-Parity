# Internal: Dependency Graph & WebGL Rendering

## 1. Graph Construction (`src/graph/graph_builder.py`)

`build_graph(sbom_doc, components, lock_deps, services, repo_name)` builds a directed `nx.DiGraph` (`parent -> child` means `parent` depends on `child`):
- Synthetic service roots: `root:<service_dir>`
- Edge `provenance` values:
  - `"sbom"`: from CycloneDX `dependencies`
  - `"lockfile:<path>"`: inferred from lockfile `requires` when SBOM lacks children
  - `"lockfile-direct"`: root -> direct dependency
  - `"inferred-no-parent"`: orphan or unreachable SCC entry attached to service root

## 2. Uncapped Export & `O(V + E)` Algorithms (`src/graph/graph_exporter.py`)

- `dependency_payload(..., cap: Optional[int] = None, initial_budget: int = 400)`:
  - **No truncation by default** (`cap=None` preserves 100% of nodes, edges, vulnerabilities, and dependency paths).
  - `_fast_descendant_counts(g)` computes descendant counts in `O(V + E)` using topological pass / `nx.condensation(g)` for cyclic graphs.
  - `_compute_initial_coords(nodes, roots)` computes deterministic layered-radial `(x, y)` coordinates in `O(V)` so WebGL opens with 0 ms layout lag.
  - `initial_visible`: prioritized subset (roots + direct + vulnerable + shortest root paths up to `initial_budget`) used for initial WebGL visibility while keeping the entire graph in browser memory.

## 3. Tree Builder (`src/graph/tree_view.py`)

- `build_tree(..., max_nodes: Optional[int] = None)` and `build_reverse_tree(..., max_nodes: Optional[int] = None)` preserve complete trees without silent truncation.

## 4. Sigma.js + Graphology WebGL Renderer (`src/ui/visualizations/graphs.py`)

- `DEP_HTML` loads `graphology@0.25.4` and `sigma@2.4.0` (UMD) and builds a complete `graphology.DirectedGraph` in memory.
- Features:
  - Adaptive visibility (`Priority`, `Direct`, `Vulnerable`, `Production`, `All` + budget slider up to `pkgs.length`).
  - Global search across **all** nodes (even hidden ones), revealing matches + shortest path to root + panning camera.
  - Click node -> Impact Analysis side panel (`ancestors`, `blast radius`, `shortestPath`, `+ Expand Children` button).
  - Double-click node -> lazy subgraph expansion of direct children/parents.
  - Layouts: `radial` (precomputed), `tree` (hierarchical depth), `force` (lightweight spring pass).
  - Offline fallback directs users to Dependency Tree and JSON export.
