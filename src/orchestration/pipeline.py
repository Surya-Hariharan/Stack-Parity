"""LangGraph state graph that runs the agent pipeline.

  discover -> classify -> plan -> lockfiles -> sbom_generate -> sbom_validate -> pipeline (Docker/CI) -> sbom_quality
        -> (conditional) sbom_second_pass -> sbom_metadata (fusion) -> graph
  graph -> [ vulnerability -> verification -> investigator ]  ||  [ typosquat -> lockfile_history -> package_risk ]     (parallel branches)
        -> risk (joins both) -> explain -> assemble -> summary -> export -> finalize

Design rules
* Agents stay deterministic and rule-based; the graph only decides order, branching and parallelism.
* The LangGraph state is thin (scan id + trail of executed nodes). Heavy objects (NetworkX graph, components, results) live in the
  in-process ``ScanState`` registered under the scan id, so checkpoints stay small.
* Every node is wrapped: it never raises into the graph (an exception becomes a recorded step error) and it is skipped with a recorded
  limitation when a step it depends on has failed.
* The graph runs in a worker thread; events are queued and delivered to the caller's ``on_event`` from the calling thread, so UI
  frameworks that need their own thread (Streamlit) keep working while the Threat and Vulnerability agents run in parallel.
* Checkpoints (SQLite) record the trail per node for audit; they are not used to resume a half-finished scan.
"""
from __future__ import annotations

import operator
import queue
import threading
import traceback
from pathlib import Path
from typing import Annotated, Any, Callable, Optional, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph

from agents.runtime import Runtime
from agents.investigator import InvestigatorAgent
from agents.memory_agent import MemoryAgent
from agents.pipeline_agent import PipelineAgent
from agents.remediation_agent import RemediationAgent, ValidatorAgent
from agents.specialists import (AnalystAgent, GraphAgent, ReconAgent, RiskAgent, SBOMAgent, ScanState, ThreatAgent, VerificationAgent,
                                VulnerabilityAgent)
from core import git_manager as gm
from orchestration import supervisor as sup
from reporting import json_exporter


class GraphState(TypedDict):
    scan_id: str
    trail: Annotated[list[str], operator.add]


_REG: dict[str, tuple[ScanState, Runtime, Optional[Path]]] = {}

# node -> (callable(st, rt, workspace), runtime steps owned by the node, steps that must not have failed)
NODES: dict[str, tuple[Callable, tuple[str, ...], tuple[str, ...]]] = {}

memory = MemoryAgent()
investigator = InvestigatorAgent()
remediation_agent = RemediationAgent()
validator_agent = ValidatorAgent()
pipeline_agent = PipelineAgent()
recon, sbom, graph_agent, vuln, ver, threat, risk, analyst = (ReconAgent(), SBOMAgent(), GraphAgent(), VulnerabilityAgent(), VerificationAgent(),
                                                             ThreatAgent(), RiskAgent(), AnalystAgent())


def _register(name: str, fn: Callable, steps: tuple[str, ...] = (), requires: tuple[str, ...] = ()) -> None:
    NODES[name] = (fn, steps, requires)


def _export(st: ScanState, rt: Runtime, ws: Optional[Path]) -> None:
    sup.finalize(st, rt)
    analyst.export(st, rt)


def _finalize(st: ScanState, rt: Runtime, ws: Optional[Path]) -> None:
    sup.cleanup(rt, ws, st.options.keep_workspace, st.result)
    sup.finalize(st, rt, final=True)


_register("discover", lambda st, rt, ws: recon.discover(st, rt), ("discover",))
_register("classify", lambda st, rt, ws: recon.classify(st, rt), ("classify",))
_register("plan", lambda st, rt, ws: sup.plan(st, rt), ("plan",))
_register("lockfiles", lambda st, rt, ws: sbom.lockfiles(st, rt), ("lockfiles",))
_register("sbom_generate", lambda st, rt, ws: sbom.generate(st, rt), ("sbom_generate",))
_register("sbom_validate", lambda st, rt, ws: sbom.validate(st, rt), ("sbom_validate",))
_register("pipeline", lambda st, rt, ws: pipeline_agent.run(st, rt), ("pipeline",))
_register("sbom_quality", lambda st, rt, ws: sbom.quality(st, rt), ("quality",))
_register("sbom_second_pass", lambda st, rt, ws: sbom.second_pass(st, rt), ("quality",))
_register("sbom_metadata", lambda st, rt, ws: sbom.fuse_metadata(st, rt), ("metadata",))
_register("graph", lambda st, rt, ws: graph_agent.build(st, rt), ("graph",))
_register("vulnerability", lambda st, rt, ws: vuln.run(st, rt), ("osv", "enrich", "trace"))
_register("verification", lambda st, rt, ws: ver.run(st, rt), ("verify",))
_register("investigator", lambda st, rt, ws: investigator.run(st, rt), ("investigate",))
_register("typosquat", lambda st, rt, ws: threat.typosquat(st, rt), ("typosquat",), ("graph",))
_register("package_risk", lambda st, rt, ws: threat.package_risk(st, rt), ("package_risk",))
_register("lockfile_history", lambda st, rt, ws: threat.lockfile_history(st, rt), ("lockfile_history",))
_register("suspicious_changes", lambda st, rt, ws: threat.suspicious_changes(st, rt), ("suspicious_changes",))
_register("risk", lambda st, rt, ws: risk.score(st, rt), ("risk",))
_register("explain", lambda st, rt, ws: risk.explain(st, rt), ("explain",), ("risk",))
_register("remediate", lambda st, rt, ws: remediation_agent.run(st, rt), ("remediate",))
_register("validate_fix", lambda st, rt, ws: validator_agent.run(st, rt), ("validate_fix",), ("remediate",))
_register("memory", lambda st, rt, ws: memory.run(st, rt), ("memory",))
_register("assemble", lambda st, rt, ws: sup.assemble(st, rt, ws))
_register("summary", lambda st, rt, ws: analyst.summarize(st, rt), ("summary",), ("risk",))
_register("export", _export, ("export",))
_register("finalize", _finalize, ("cleanup",))


def _wrap(name: str) -> Callable[[GraphState], dict]:
    fn, steps, requires = NODES[name]

    def run(state: GraphState) -> dict:
        st, rt, ws = _REG[state["scan_id"]]
        if st.options.cancelled and st.options.cancelled():
            from concurrent.futures import CancelledError
            raise CancelledError("Scan cancelled")
        failed = [r for r in requires if rt.status.get(r) == "error"]
        try:
            if st.options.offline and name in {"vulnerability", "verification", "investigator"}:
                for sid in steps:
                    rt.skip(sid, "network lookup disabled for offline scan")
            elif failed:
                for sid in steps:
                    if rt.status.get(sid) == "pending":
                        rt.skip(sid, f"skipped: required step '{failed[0]}' failed")
                st.result.setdefault("limitations", []).append(f"'{name}' was skipped because '{failed[0]}' failed; related sections are empty.")
            else:
                fn(st, rt, ws)
        except Exception as e:  # a node must never take the pipeline down
            sid = next((x for x in steps if rt.status.get(x) in ("running", "pending")), steps[0] if steps else None)
            if sid:
                rt.fail(sid, f"{type(e).__name__}: {str(e)[:300]}")
                rt.errors[-1]["trace"] = traceback.format_exc()[-500:]
            else:
                rt.errors.append({"stage": name, "error": f"{type(e).__name__}: {str(e)[:300]}"})
            st.result.setdefault("limitations", []).append(f"Stage '{name}' failed ({type(e).__name__}); its results are missing or partial.")
        return {"trail": [name]}

    run.__name__ = name
    return run


def build_graph() -> StateGraph:
    g = StateGraph(GraphState)
    for name in NODES:
        g.add_node(name, _wrap(name))
    chain = ["discover", "classify", "plan", "lockfiles", "sbom_generate", "sbom_validate", "pipeline", "sbom_quality"]
    g.add_edge(START, chain[0])
    for a, b in zip(chain, chain[1:]):
        g.add_edge(a, b)

    def route_quality(state: GraphState) -> str:
        return "sbom_second_pass" if SBOMAgent.wants_second_pass(_REG[state["scan_id"]][0]) else "sbom_metadata"

    g.add_conditional_edges("sbom_quality", route_quality, {"sbom_second_pass": "sbom_second_pass", "sbom_metadata": "sbom_metadata"})
    g.add_edge("sbom_second_pass", "sbom_metadata")
    g.add_edge("sbom_metadata", "graph")
    g.add_edge("graph", "vulnerability")  # parallel branch A
    g.add_edge("graph", "typosquat")  # parallel branch B
    g.add_edge("vulnerability", "verification")
    g.add_edge("verification", "investigator")
    g.add_edge("typosquat", "lockfile_history")
    g.add_edge("lockfile_history", "package_risk")
    g.add_edge("package_risk", "suspicious_changes")
    g.add_edge(["investigator", "suspicious_changes"], "risk")  # join: waits for both branches
    for a, b in (("risk", "explain"), ("explain", "remediate"), ("remediate", "validate_fix"), ("validate_fix", "memory"), ("memory", "assemble"), ("assemble", "summary"), ("summary", "export"), ("export", "finalize"), ("finalize", END)):
        g.add_edge(a, b)
    return g


PHASES = {"Discover": "#2563eb", "Inventory": "#0891b2", "Detect": "#d97706", "Analyze": "#7c3aed", "Remediate & Validate": "#059669", "Report": "#64748b"}
_PHASE_OF = {"Recon Agent": "Discover", "Supervisor": "Discover", "Pipeline Agent": "Discover", "SBOM Agent": "Inventory", "Graph Agent": "Inventory",
             "Vulnerability Agent": "Detect", "Verification Agent": "Detect", "Threat Agent": "Detect", "Investigator Agent": "Analyze", "Risk Agent": "Analyze",
             "Remediation Agent": "Remediate & Validate", "Validator Agent": "Remediate & Validate", "Memory Agent": "Report", "Analyst Agent": "Report"}


def workflow_payload() -> dict:
    """Agent-level view of the real compiled LangGraph: one box per agent, edges collapsed from the graph's node edges
    (backward edges such as the second SBOM pass are dropped so the diagram stays a readable left-to-right flow)."""
    from agents.runtime import AGENT_ROLES, STEPS
    agent_of = {sid: ag for sid, ag, _ in STEPS}
    label_of = {sid: lab for sid, _, lab in STEPS}
    owner = {name: (agent_of.get(steps[0], "Supervisor") if steps else "Analyst Agent") for name, (_, steps, _) in NODES.items()}
    order = list(dict.fromkeys(owner.values()))
    edges: list[list] = []
    for e in build_graph().compile().get_graph().edges:
        if e.source in owner and e.target in owner:
            a, b = owner[e.source], owner[e.target]
            if a != b and order.index(a) < order.index(b) and [a, b] not in [x[:2] for x in edges]:
                edges.append([a, b])
    edges.append(["Pipeline Agent", "Risk Agent"])  # container/CI findings feed the risk model
    nodes = [{"id": a, "label": a.replace(" Agent", ""), "phase": _PHASE_OF.get(a, "Report"), "role": AGENT_ROLES.get(a, ""),
              "steps": [label_of[s] for _, (_, steps, _) in NODES.items() for s in steps if agent_of.get(s) == a and s in label_of] if a != "Analyst Agent" else
                       [label_of[s] for s in ("summary", "export")],
              "ai": a in ("Investigator Agent", "Risk Agent"), "approval": a in ("Remediation Agent", "Validator Agent")} for a in order]
    return {"nodes": nodes, "edges": edges, "colors": PHASES}


def mermaid() -> str:
    try:
        return build_graph().compile().get_graph().draw_mermaid()
    except Exception:
        return ""


def run_pipeline(st: ScanState, rt: Runtime, workspace: Optional[Path]) -> dict[str, Any]:
    """Execute the graph for one scan and return the assembled result (always a full-schema dict)."""
    s, db, info = st.ctx.s, st.ctx.db, st.info
    _REG[info.scan_id] = (st, rt, workspace)
    deliver = rt.on_event
    q: "queue.Queue[Any]" = queue.Queue()
    rt.on_event = q.put  # worker-thread events are replayed to the caller's callback from the caller's thread
    box: dict[str, Any] = {}
    interrupted = threading.Event()
    requested = st.options.cancelled
    st.options.cancelled = lambda: interrupted.is_set() or bool(requested and requested())

    def worker() -> None:
        try:
            with SqliteSaver.from_conn_string(str(s.data_dir / "checkpoints.db")) as cp:
                app = build_graph().compile(checkpointer=cp)
                out = app.invoke({"scan_id": info.scan_id, "trail": []}, {"configurable": {"thread_id": info.scan_id}})
                box["trail"] = out.get("trail", [])
        except BaseException as e:  # noqa: BLE001 - surfaced to the caller below
            box["error"] = e
        finally:
            q.put(None)

    t = threading.Thread(target=worker, name=f"scan-{info.scan_id}", daemon=True)
    t.start()
    try:
        while True:
            try:
                ev = q.get(timeout=0.2)  # a bounded wait keeps Ctrl+C responsive on Windows
            except queue.Empty:
                continue
            if ev is None:
                break
            if deliver:
                try:
                    deliver(ev)
                except Exception:
                    rt.callback_errors += 1
    except KeyboardInterrupt:
        interrupted.set()  # the worker stops before its next stage; the caller removes any workspace
        raise
    finally:
        rt.on_event = deliver
        t.join(timeout=30 if interrupted.is_set() else None)
        _REG.pop(info.scan_id, None)
    st.options.cancelled = requested
    res = st.result
    from concurrent.futures import CancelledError
    if isinstance(box.get("error"), CancelledError):
        raise box["error"]
    if "error" in box:  # the graph machinery itself failed (not an agent): return what exists, flagged
        rt.errors.append({"stage": "orchestration", "error": f"{type(box['error']).__name__}: {str(box['error'])[:300]}"})
        res.setdefault("limitations", []).append("The orchestration engine failed; the result is partial.")
        sup.assemble(st, rt, workspace)
        sup.cleanup(rt, workspace, st.options.keep_workspace, res)
        sup.finalize(st, rt, final=True)
    res["orchestration"] = {"engine": "langgraph", "trail": box.get("trail", []), "checkpoint_thread": info.scan_id,
                            "callback_errors": rt.callback_errors, "graph": mermaid()}
    try:
        json_exporter.write_all(res, s.artifacts_dir / "scans", st.prefix)
    except Exception as e:
        res.setdefault("errors", []).append({"stage": "export", "error": f"{type(e).__name__}: {str(e)[:300]}"})
        res["status"] = "completed_with_errors"
        res["limitations"].append("Some JSON exports could not be written. Saved results can still be exported from StackParity.")
        from reporting.view import coverage
        res["coverage"] = coverage(res)
    try:
        db.save_scan(res)
    except Exception as e:  # never silent: the user must know the result was not persisted
        res.setdefault("errors", []).append({"stage": "persist", "error": f"{type(e).__name__}: {str(e)[:300]}"})
        res["status"] = "completed_with_errors"
        res["limitations"].append("The result could not be saved to the database.")
    else:
        try:
            for old in db.prune_repo(info.url, s.keep_scans_per_repo):
                gm.remove_artifacts(s, old)
        except Exception as e:
            res["limitations"].append(f"Older scan cleanup failed: {type(e).__name__}: {str(e)[:300]}")
    return res
