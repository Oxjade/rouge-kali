"""Deterministic pipeline controller — the non-model control path.

The field consensus (PentestChain, the autonomous PentestGPT controller, etc.):
keep the LLM OUT of the control path. A fixed controller decides what runs; the
model (if any) only reasons over results. This module is that controller.

It walks a FIXED phase sequence — ENUMERATE -> PROBE -> TEST -> CVE -> POC ->
CONFIRM — and for every in-scope node runs that phase's full tool battery
(batteries.py) plus, in TEST, every installed category-appropriate registry tool,
so the whole Kali toolset is used. The order is deterministic: same graph +
registry -> identical step trace (written to run-manifest.json), on any model or
no model. Each run also maintains the engagement TODO.

Safety: ENUMERATE/PROBE are passive; TEST/POC/CONFIRM are intrusive and run only
with authorization. scope:"out" is never touched. Dry-run by default.
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402
from batteries import BATTERIES, PHASES, SPECIAL_PHASES, AUGMENT_TEST_TYPES  # noqa: E402
from orchestrator.orchestrate import (  # noqa: E402
    load_registry, _tool_meta, _action, target_for_node, suggest_tools,
    DEFAULT_REGISTRY, STATE_ROOT,
)
from orchestrator.todo import EngagementTodo  # noqa: E402

DEFAULT_GRAPH = PLATFORM_ROOT / "examples" / "sample-graph.json"


def _targetable(meta):
    inv = str(meta.get("invocation") or "")
    return "{target}" in inv and "<" not in inv


def _battery_tools(phase, node, registry, augment, augment_limit=12):
    """Ordered, de-duplicated tool list for (phase, node) — deterministic.
    augment_limit caps how many extra registry tools TEST pulls per node; at
    maximum intensity it is effectively uncapped (every category-appropriate
    installed tool runs — nothing held back)."""
    tools = []
    for (p, applies, toollist, _intrusive) in BATTERIES:
        if p == phase and applies(node):
            for t in toollist:
                if t not in tools:
                    tools.append(t)
    if phase == "test" and augment and node.get("type") in AUGMENT_TEST_TYPES:
        extra = suggest_tools(node, registry, limit=augment_limit, installed_only=True)
        for e in sorted(extra, key=lambda x: x["tool"]):
            t = e["tool"]
            if t not in tools:
                tools.append(t)
    return tools


class Controller(object):
    def __init__(self, graph, registry, executor, *, authorized=False, src=None,
                 api_key=None, state_dir=None, dry_run=True, enrich_cve=True,
                 augment=True, graph_path=None, specs=None, spec_dir=None, js_dir=None,
                 intensity="standard"):
        self.g = graph
        self.registry = registry
        self.executor = executor
        self.authorized = bool(authorized)
        self.src = src
        self.api_key = api_key
        self.dry_run = bool(dry_run)
        self.enrich_cve = bool(enrich_cve)
        # Intensity controls THOROUGHNESS only (never scope/authorization/proof).
        # intense/maximum = hold nothing back: full registry battery per node,
        # auto-discover specs in the source tree, no caps.
        self.intensity = str(intensity or "standard").lower()
        self._exhaustive = self.intensity in ("intense", "maximum")
        self.augment = True if self._exhaustive else bool(augment)
        self.augment_limit = {"standard": 12, "intense": 40, "maximum": 1000}.get(
            self.intensity, 12)
        self.graph_path = graph_path
        self.specs = list(specs or [])   # OpenAPI/Swagger/Postman/GraphQL spec files
        self.spec_dir = spec_dir         # dir to scan for specs
        self.js_dir = js_dir             # dir of fetched JS bundles to mine
        self.target = graph.to_dict().get("target", "target")
        self.state = Path(state_dir) if state_dir else (STATE_ROOT / self.target)
        self.manifest = []           # the deterministic step trace
        self.seen = set()            # (phase, tool, node_id)
        self.todo = EngagementTodo(target=self.target)
        self.coverage = None         # endpoint coverage report (filled after the run)

    # -- helpers ----------------------------------------------------------
    def _in_scope_sorted(self):
        return sorted(self.g.in_scope(), key=lambda n: n.get("id", ""))

    def _save(self):
        if self.graph_path:
            try:
                self.g.save(self.graph_path)
            except Exception:
                pass

    def _record(self, phase, tool, node_id, status, detail=None, command=None,
                added=(0, 0), evidence=None):
        step = {"phase": phase, "tool": tool, "node": node_id, "status": status,
                "command": command, "added_nodes": added[0], "added_edges": added[1],
                "detail": detail, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if evidence:
            step["evidence"] = str(evidence)[:400]
        self.manifest.append(step)
        tid = "{}-{}-{}".format(phase, tool, node_id or "-")
        tstatus = {"done": "done", "ran": "done", "planned": "pending",
                   "skipped": "skipped"}.get(status, "pending")
        self.todo.add("{}: {} on {}".format(phase, tool, node_id or self.target),
                      phase=phase, item_id=tid, status=tstatus, reason=detail)

    def _run_action(self, phase, tool, node):
        node_id = node.get("id")
        key = (phase, tool, node_id)
        if key in self.seen:
            return
        self.seen.add(key)
        if tool not in self.registry:
            self._record(phase, tool, node_id, "skipped", "not in registry")
            return
        meta = _tool_meta(self.registry, tool)
        if not _targetable(meta):
            self._record(phase, tool, node_id, "skipped",
                         "invocation not directly targetable")
            return
        target = target_for_node(self.g, node)
        action = _action(self.g, self.registry, tool, node, target,
                         "{} battery".format(phase))
        if self.dry_run:
            self._record(phase, tool, node_id, "planned",
                         "would run" if action["safe"] else "would run (intrusive)",
                         command=action["command"])
            return
        res = self.executor.run(action)
        if "skipped" in res:
            self._record(phase, tool, node_id, "skipped", res["skipped"],
                         command=action["command"])
            return
        nodes, edges = res.get("nodes", []), res.get("edges", [])
        self.g.merge({"nodes": nodes, "edges": edges})
        self._save()
        self._record(phase, tool, node_id, "ran", command=action["command"],
                     added=(len(nodes), len(edges)))

    # -- endpoint ingestion (ENUMERATE) -----------------------------------
    def _ingest_endpoints(self):
        """Exhaustively pull endpoints that crawling misses — source routes,
        API specs, JS bundles — so microservice/gateway endpoints become nodes
        and the TEST battery hits them. Local/passive: runs in dry-run too."""
        def _merge(tool, parsed, detail=None):
            n = parsed.get("nodes", []) if parsed else []
            e = parsed.get("edges", []) if parsed else []
            self.g.merge({"nodes": n, "edges": e})
            self._save()
            self._record("enumerate", tool, None, "ran",
                         detail or "ingested {} endpoint node(s)".format(len(n)),
                         added=(len(n), len(e)))

        # 1) declared routes in a source tree (microservice endpoints)
        if self.src:
            try:
                from endpoints.route_extract import extract_routes
                _merge("route-extract", extract_routes(self.src))
            except Exception as exc:  # noqa: BLE001
                self._record("enumerate", "route-extract", None, "skipped",
                             "unavailable: {}".format(exc))
        # 2) API specs (OpenAPI/Swagger/Postman/GraphQL)
        spec_files = list(self.specs)
        spec_roots = []
        if self.spec_dir and os.path.isdir(self.spec_dir):
            spec_roots.append(self.spec_dir)
        # intense/maximum: auto-hunt specs in the source tree too (no flag needed)
        if self._exhaustive and self.src and os.path.isdir(self.src):
            spec_roots.append(self.src)
        for sroot in spec_roots:
            for r, _d, fs in os.walk(sroot):
                for f in fs:
                    low = f.lower()
                    if low.endswith((".graphql", ".gql")) or (
                            low.endswith((".json", ".yaml", ".yml")) and
                            any(k in low for k in ("openapi", "swagger", "api", "postman", "spec"))):
                        spec_files.append(os.path.join(r, f))
        if spec_files:
            try:
                from endpoints.spec_ingest import ingest_path
                for sf in sorted(set(spec_files)):
                    try:
                        _merge("spec-ingest", ingest_path(sf), "spec: " + os.path.basename(sf))
                    except Exception as exc:  # noqa: BLE001
                        self._record("enumerate", "spec-ingest", None, "skipped",
                                     "{}: {}".format(os.path.basename(sf), exc))
            except Exception as exc:  # noqa: BLE001
                self._record("enumerate", "spec-ingest", None, "skipped",
                             "unavailable: {}".format(exc))
        # 3) JS bundles already fetched to disk
        if self.js_dir and os.path.isdir(self.js_dir):
            try:
                from endpoints.js_mine import mine_dir
                _merge("js-mine", mine_dir(self.js_dir))
            except Exception as exc:  # noqa: BLE001
                self._record("enumerate", "js-mine", None, "skipped",
                             "unavailable: {}".format(exc))

    # -- special phases ---------------------------------------------------
    def _phase_cve(self):
        if not self.enrich_cve:
            self._record("cve", "cveintel", None, "skipped", "disabled")
            return
        if self.dry_run:
            self._record("cve", "cveintel", None, "planned",
                         "would enrich services from NVD/KEV/EPSS/OSV")
            return
        try:
            from cveintel.enrich import enrich_graph
            parsed = enrich_graph(self.g, api_key=self.api_key)
            self.g.merge(parsed)
            self._save()
            self._record("cve", "cveintel", None, "ran",
                         added=(len(parsed.get("nodes", [])), len(parsed.get("edges", []))))
        except Exception as exc:  # noqa: BLE001
            self._record("cve", "cveintel", None, "skipped", "error: {}".format(exc))

    def _phase_poc(self):
        # Mark every unconfirmed finding poc-pending; run code-graph if --src given.
        if self.src and not self.dry_run:
            try:
                from codegraph.python_analyzer import analyze_path
                parsed = analyze_path(self.src)
                self.g.merge(parsed)
                self._save()
                self._record("poc", "codegraph", None, "ran",
                             added=(len(parsed.get("nodes", [])), len(parsed.get("edges", []))))
            except Exception as exc:  # noqa: BLE001
                self._record("poc", "codegraph", None, "skipped", "error: {}".format(exc))
        elif self.src:
            self._record("poc", "codegraph", None, "planned", "would taint-analyze --src")
        for f in sorted(self.g.nodes_by_type("finding"), key=lambda n: n.get("id", "")):
            if (f.get("props") or {}).get("status") == "unconfirmed":
                f.setdefault("props", {}).setdefault("poc", "pending")
        self._save()

    def _phase_confirm(self):
        from rce.verify import confirm
        for f in sorted(self.g.nodes_by_type("finding"), key=lambda n: n.get("id", "")):
            props = f.get("props") or {}
            if props.get("status") != "unconfirmed":
                continue
            fid = f.get("id")
            target = target_for_node(self.g, f)
            if self.dry_run:
                self._record("confirm", "oracle", fid, "planned",
                             "would prove with the RCE oracle")
                self.todo.add("Verify finding: {}".format(f.get("label") or fid),
                              phase="confirm", item_id="verify-" + fid,
                              status="pending", reason="unconfirmed")
                continue
            res = confirm(f, target, authorized=self.authorized)
            self._save()
            status = "ran" if res.get("ran") else "skipped"
            self._record("confirm", res.get("tool") or "oracle", fid, status,
                         res.get("reason"), command=res.get("command"),
                         evidence=props.get("evidence"))
            self.todo.add("Verify finding: {}".format(f.get("label") or fid),
                          phase="confirm", item_id="verify-" + fid,
                          status="done" if res.get("status") == "confirmed" else "pending",
                          reason=res.get("reason"))

    # -- the run ----------------------------------------------------------
    def run(self):
        for phase in PHASES:
            if phase == "enumerate":
                # discover endpoints first (specs/source/js), then the node battery
                self._ingest_endpoints()
                for node in self._in_scope_sorted():
                    for tool in _battery_tools(phase, node, self.registry, self.augment, self.augment_limit):
                        self._run_action(phase, tool, node)
            elif phase == "cve":
                self._phase_cve()
            elif phase == "poc":
                self._phase_poc()
            elif phase == "confirm":
                self._phase_confirm()
            else:
                for node in self._in_scope_sorted():
                    for tool in _battery_tools(phase, node, self.registry, self.augment, self.augment_limit):
                        self._run_action(phase, tool, node)
            self._write_artifacts()
        self._coverage_gate()
        self._write_artifacts()
        return self.summary()

    def _coverage_gate(self):
        """Every endpoint must have been touched by TEST. Flag any that weren't."""
        try:
            from endpoints.coverage import endpoint_coverage
        except Exception:
            return
        cov = endpoint_coverage(self.g, self.manifest)
        self.coverage = cov
        for g in cov["gaps"]:
            self.todo.add(
                "UNCOVERED endpoint — must test: {}".format(g["id"]),
                phase="test", item_id="cover-" + g["id"], status="pending",
                reason="{} (service {}, via {})".format(
                    g["coverage"], g.get("service") or "?", g.get("source") or "?"))

    def _write_artifacts(self):
        try:
            os.makedirs(str(self.state), exist_ok=True)
            with open(str(self.state / "run-manifest.json"), "w", encoding="utf-8") as fh:
                json.dump({"target": self.target, "dry_run": self.dry_run,
                           "authorized": self.authorized, "phases": PHASES,
                           "steps": self.manifest}, fh, indent=1)
            self.todo.save(str(self.state / "todo.json"))
            self.todo.save_markdown(str(self.state / "todo.md"))
            if self.coverage is not None:
                with open(str(self.state / "coverage.json"), "w", encoding="utf-8") as fh:
                    json.dump(self.coverage, fh, indent=1)
                try:
                    from endpoints.coverage import render_md
                    with open(str(self.state / "coverage.md"), "w", encoding="utf-8") as fh:
                        fh.write(render_md(self.coverage, self.target))
                except Exception:
                    pass
        except Exception:
            pass

    def summary(self):
        by_status = {}
        for s in self.manifest:
            by_status[s["status"]] = by_status.get(s["status"], 0) + 1
        return {"target": self.target, "steps": len(self.manifest),
                "intensity": self.intensity,
                "by_status": by_status, "manifest": self.manifest,
                "findings": len(self.g.nodes_by_type("finding")),
                "coverage": self.coverage,
                "complete": (self.coverage or {}).get("complete", True),
                "state_dir": str(self.state)}


def run_pipeline(graph, registry, executor=None, **kw):
    return Controller(graph, registry, executor, **kw).run()


def _print(summary, dry_run):
    print("=" * 72)
    print(" DETERMINISTIC PIPELINE  (target: {}, intensity: {})".format(
        summary["target"], summary.get("intensity", "standard")))
    print(" {}".format("DRY-RUN — fixed plan, nothing executed." if dry_run
                        else "EXECUTED."))
    print("=" * 72)
    cur = None
    for s in summary["manifest"]:
        if s["phase"] != cur:
            cur = s["phase"]
            print("\n[{}]".format(cur.upper()))
        print("  {:<8} {:<12} {:<28} {}".format(
            s["status"], s["tool"], (s["node"] or "-")[:28], s.get("detail") or ""))
    print("\n" + "-" * 72)
    print(" steps: {}  |  {}".format(summary["steps"], summary["by_status"]))
    cov = summary.get("coverage")
    if cov is not None:
        print(" ENDPOINT COVERAGE: {}/{} touched — {}".format(
            cov["covered"], cov["total"],
            "COMPLETE" if cov["complete"] else "INCOMPLETE ({} gap(s))".format(len(cov["gaps"]))))
        for g in cov["gaps"][:20]:
            print("   ! UNCOVERED {}  (service {}, via {}) — {}".format(
                g["id"], g.get("service") or "?", g.get("source") or "?", g["coverage"]))
        if len(cov["gaps"]) > 20:
            print("   ... +{} more (see coverage.md)".format(len(cov["gaps"]) - 20))
    print(" manifest + todo + coverage: {}".format(summary["state_dir"]))
    print(" Same graph + registry -> identical step trace, any model or none.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Deterministic pentest pipeline controller.")
    ap.add_argument("--graph", default=str(DEFAULT_GRAPH))
    ap.add_argument("--registry", default=str(DEFAULT_REGISTRY))
    ap.add_argument("--run", action="store_true", help="execute (default: dry-run plan)")
    ap.add_argument("--authorized", action="store_true", help="allow intrusive phases")
    ap.add_argument("--src", default=None,
                    help="source tree: code-graph taint AND microservice route extraction")
    ap.add_argument("--spec", action="append", default=[],
                    help="API spec file (OpenAPI/Swagger/Postman/GraphQL); repeatable")
    ap.add_argument("--spec-dir", default=None, help="dir to scan for API specs")
    ap.add_argument("--js-dir", default=None, help="dir of fetched JS bundles to mine for endpoints")
    ap.add_argument("--state-dir", default=None)
    ap.add_argument("--no-cve", action="store_true")
    ap.add_argument("--intensity", choices=["standard", "intense", "maximum"],
                    default="standard",
                    help="thoroughness profile. intense/maximum = hold nothing back: "
                         "full registry battery per node, auto-discover specs in --src, "
                         "no caps. Scope/authorization/proof still apply.")
    ap.add_argument("--no-augment", action="store_true",
                    help="TEST uses only the named battery, not the full registry")
    ap.add_argument("--api-key", default=os.environ.get("NVD_API_KEY"))
    args = ap.parse_args(argv)

    graph = Graph.load(args.graph)
    registry = load_registry(args.registry)
    executor = None
    if args.run:
        from orchestrator.autoloop import RealExecutor
        executor = RealExecutor(authorized=args.authorized, state_dir=args.state_dir)
    summary = run_pipeline(
        graph, registry, executor,
        authorized=args.authorized, src=args.src, api_key=args.api_key,
        state_dir=args.state_dir, dry_run=not args.run,
        enrich_cve=not args.no_cve, augment=not args.no_augment,
        graph_path=args.graph if args.run else None,
        specs=args.spec, spec_dir=args.spec_dir, js_dir=args.js_dir,
        intensity=args.intensity,
    )
    _print(summary, dry_run=not args.run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
