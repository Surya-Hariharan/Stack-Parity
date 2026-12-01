# Dependency graph and dashboard

StackParity represents a dependency as a directed edge from the component that declares or depends on it to the component it uses. Nodes and edges support package tracing, finding investigation, and the browser graph.

## Build and inspect the graph

- The [graph builder](../../src/graph/graph_builder.py) combines inventory and lockfile relationships into a NetworkX directed graph. Synthetic roots represent discovered services. Edge provenance records the source of each relationship, including inferred edges that attach otherwise disconnected components.
- The [dependency tracer](../../src/graph/dependency_tracer.py) finds paths from service roots to matching packages. Configurable path limits bound evidence work.
- The [graph exporter](../../src/graph/graph_exporter.py) serializes nodes, edges, and graph metadata. Graph export preserves topology independently of how many paths are shown as evidence or how many nodes are drawn in a browser.

## Read the same data in the dashboard

The [Starlette server](../../src/stackparity/web_server.py) loads the stored scan, attaches the [shared reporting view](../../src/reporting/view.py), and delivers the result to the [React app](../../frontend/src/App.tsx). The [scan sync hook](../../frontend/src/hooks/useScanSync.ts) subscribes to updates from the local WebSocket. Scan views can follow the latest result or remain pinned to a selected scan.

The [dependency graph page](../../frontend/src/pages/GraphPage.tsx) searches the loaded nodes and draws a subset in an SVG. Selecting a node adds its direct neighbors to the drawing. Counts and classifications come from the backend view. The standalone Streamlit option uses the [legacy visualizations](../../src/ui/visualizations/graphs.py).

## Verify a dashboard change

The [Chromium test](../../frontend/tests/dashboard.spec.mjs) starts an installed CLI, scans sample projects, and compares the dashboard with stored records. It checks counts, coverage, graph data, exports, remediation results, and pinned versus latest scans. See [Contributing](../../CONTRIBUTING.md) for the commands.
