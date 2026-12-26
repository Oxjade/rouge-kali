import sys
import tempfile
import unittest
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402
from orchestrator.orchestrate import load_registry, DEFAULT_REGISTRY  # noqa: E402
from orchestrator.autoloop import SimulatedExecutor  # noqa: E402
from batteries import PHASES  # noqa: E402
import pipeline  # noqa: E402

REG = load_registry(str(DEFAULT_REGISTRY))


def _graph():
    g = Graph("shop.example.com")
    g.upsert_node({"id": "host:10.0.0.10", "type": "host", "scope": "in", "label": "10.0.0.10"})
    g.upsert_node({"id": "service:10.0.0.10:443", "type": "service", "scope": "in",
                   "label": "https / nginx", "props": {"port": 443, "product": "nginx"}})
    g.upsert_node({"id": "endpoint:https://10.0.0.10/search", "type": "endpoint",
                   "scope": "in", "label": "/search", "props": {"url": "https://10.0.0.10/search"}})
    g.upsert_node({"id": "finding:sqli-1", "type": "finding", "scope": "in",
                   "label": "possible SQLi", "props": {"status": "unconfirmed",
                   "vuln_class": "sqli", "cwe": "CWE-89", "severity": "high"}})
    g.upsert_node({"id": "host:198.51.100.7", "type": "host", "scope": "out",
                   "label": "cdn (out of scope)"})
    return g


class PipelineTests(unittest.TestCase):
    def test_phases_in_fixed_order(self):
        s = pipeline.run_pipeline(_graph(), REG, None, dry_run=True, enrich_cve=True)
        seen_phases = []
        for step in s["manifest"]:
            if step["phase"] not in seen_phases:
                seen_phases.append(step["phase"])
        # phases appear in the canonical order (subset, but never out of order)
        idx = [PHASES.index(p) for p in seen_phases]
        self.assertEqual(idx, sorted(idx))

    def test_deterministic_trace(self):
        # Same graph + registry -> identical (phase, tool, node) step trace.
        def trace():
            s = pipeline.run_pipeline(_graph(), REG, None, dry_run=True, enrich_cve=True)
            return [(x["phase"], x["tool"], x["node"]) for x in s["manifest"]]
        self.assertEqual(trace(), trace())

    def test_out_of_scope_never_touched(self):
        s = pipeline.run_pipeline(_graph(), REG, None, dry_run=True)
        self.assertFalse(any(x["node"] == "host:198.51.100.7" for x in s["manifest"]))

    def test_http_service_gets_test_battery(self):
        s = pipeline.run_pipeline(_graph(), REG, None, dry_run=True)
        test_tools = {x["tool"] for x in s["manifest"]
                      if x["phase"] == "test" and x["node"] == "service:10.0.0.10:443"}
        # the named web battery must be present (as planned steps)
        self.assertTrue({"nuclei", "nikto"}.issubset(test_tools))

    def test_dryrun_plans_confirm_for_unconfirmed(self):
        s = pipeline.run_pipeline(_graph(), REG, None, dry_run=True)
        conf = [x for x in s["manifest"] if x["phase"] == "confirm"]
        self.assertTrue(conf)
        self.assertTrue(all(x["status"] == "planned" for x in conf))

    def test_execute_with_simulated_executor(self):
        # Intrusive TEST tools run only when authorized; SimulatedExecutor returns
        # canned results so the controller progresses deterministically, no tools.
        canned = {"nuclei": {"nodes": [{"id": "finding:nuclei-x", "type": "finding",
                  "scope": "in", "label": "x", "props": {"status": "unconfirmed",
                  "severity": "low"}}], "edges": []}}
        g = _graph()
        with tempfile.TemporaryDirectory() as d:
            s = pipeline.run_pipeline(
                g, REG, SimulatedExecutor(canned),
                authorized=True, dry_run=False, enrich_cve=False, augment=False,
                state_dir=d, graph_path=None)
            ran = [x for x in s["manifest"] if x["status"] == "ran"]
            self.assertTrue(ran)
            self.assertTrue((Path(d) / "run-manifest.json").exists())
            self.assertTrue((Path(d) / "todo.md").exists())

    def test_augment_adds_registry_tools(self):
        # With augment on, TEST pulls extra installed registry tools for the service.
        s_aug = pipeline.run_pipeline(_graph(), REG, None, dry_run=True, augment=True)
        s_no = pipeline.run_pipeline(_graph(), REG, None, dry_run=True, augment=False)
        n_aug = len([x for x in s_aug["manifest"] if x["phase"] == "test"])
        n_no = len([x for x in s_no["manifest"] if x["phase"] == "test"])
        self.assertGreaterEqual(n_aug, n_no)


    def test_intensity_maximum_is_exhaustive_and_scoped(self):
        # maximum: full-force thoroughness, but scope still binds.
        mx = pipeline.run_pipeline(_graph(), REG, None, dry_run=True, intensity="maximum")
        std = pipeline.run_pipeline(_graph(), REG, None, dry_run=True, intensity="standard")
        n_mx = len([s for s in mx["manifest"] if s["phase"] == "test"])
        n_std = len([s for s in std["manifest"] if s["phase"] == "test"])
        self.assertGreaterEqual(n_mx, n_std)          # holds nothing back
        self.assertEqual(mx["intensity"], "maximum")
        # scope is NOT removed by intensity: out-of-scope node still untouched
        self.assertFalse(any(s["node"] == "host:198.51.100.7" for s in mx["manifest"]))


if __name__ == "__main__":
    unittest.main()
