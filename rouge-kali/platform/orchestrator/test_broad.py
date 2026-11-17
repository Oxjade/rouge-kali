#!/usr/bin/env python3
"""Offline tests for the registry-driven "broad" toolset planning/loop.

No real tools: installations are forced with a monkeypatched shutil.which and
execution uses SimulatedExecutor.

Run from platform/ with:
    python3 -m unittest orchestrator.test_broad
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph
from orchestrator.orchestrate import plan_registry
from orchestrator.autoloop import run_loop, SimulatedExecutor

REGISTRY = {
    "amass": {
        "name": "amass", "binary": "amass", "category": "recon", "safe": True,
        "invocation": "amass enum -passive -d {target} -json {outfile}",
        "parser": None, "output_format": "json",
    },
    "masscan": {
        "name": "masscan", "binary": "masscan", "category": "recon", "safe": False,
        "invocation": "masscan -p1-65535 --rate 1000 -oX {outfile} {target}",
        "parser": None, "output_format": "xml",
    },
    "nikto": {
        "name": "nikto", "binary": "nikto", "category": "web", "safe": False,
        "invocation": "nikto -h {target} -Format json -output {outfile}",
        "parser": "nikto", "output_format": "json",
    },
    "wfuzz": {
        "name": "wfuzz", "binary": "wfuzz", "category": "web", "safe": False,
        # literal <url> placeholder + no {target}: must NOT be auto-planned
        "invocation": "wfuzz [options] -z payload <url>",
        "parser": None, "output_format": "text",
    },
    "notarget": {
        "name": "notarget", "binary": "notarget", "category": "web", "safe": True,
        "invocation": "notarget --scan",
        "parser": None, "output_format": "text",
    },
}


def _domain_graph():
    g = Graph(target="example.com")
    g.upsert_node({
        "id": "domain:example.com", "type": "domain", "label": "example.com",
        "scope": "in", "props": {"apex": "example.com"}, "source_tool": "seed",
    })
    return g


class TestPlanRegistry(unittest.TestCase):
    def setUp(self):
        self._p = mock.patch.object(shutil, "which", return_value="/usr/bin/x")
        self._p.start()
        self.addCleanup(self._p.stop)

    def test_only_targetable_installed_tools(self):
        names = [a["tool"] for a in plan_registry(_domain_graph(), REGISTRY)]
        self.assertIn("amass", names)
        # literal <...> placeholder and no-{target} templates are excluded
        self.assertNotIn("wfuzz", names)
        self.assertNotIn("notarget", names)

    def test_actions_carry_binary_and_category(self):
        acts = {a["tool"]: a for a in plan_registry(_domain_graph(), REGISTRY)}
        self.assertEqual(acts["amass"]["binary"], "amass")
        self.assertEqual(acts["amass"]["category"], "recon")
        self.assertTrue(acts["amass"]["broad"])

    def test_exclude_is_respected(self):
        g = _domain_graph()
        acts = plan_registry(g, REGISTRY, exclude={("amass", "domain:example.com")})
        self.assertNotIn("amass", [a["tool"] for a in acts])


class TestBroadLoop(unittest.TestCase):
    def setUp(self):
        self._p = mock.patch.object(shutil, "which", return_value="/usr/bin/x")
        self._p.start()
        self.addCleanup(self._p.stop)

    def _canned(self):
        return {
            "amass": {"nodes": [{
                "id": "subdomain:api.example.com", "type": "subdomain",
                "label": "api.example.com", "scope": "in",
                "props": {"host": "api.example.com"}, "source_tool": "amass",
            }], "edges": []},
            "masscan": {"nodes": [{
                "id": "service:10.0.0.9:443", "type": "service",
                "label": "443", "scope": "in",
                "props": {"port": 443}, "source_tool": "masscan",
            }], "edges": []},
        }

    def test_broad_off_runs_nothing(self):
        g = _domain_graph()
        summary = run_loop(g, REGISTRY, SimulatedExecutor(self._canned()),
                           max_rounds=6, authorized=True, enrich_cve=False,
                           broad=False)
        self.assertEqual(summary["history"], [])
        self.assertTrue(summary["converged"])

    def test_broad_runs_safe_tool(self):
        g = _domain_graph()
        summary = run_loop(g, REGISTRY, SimulatedExecutor(self._canned()),
                           max_rounds=6, authorized=False, enrich_cve=False,
                           broad=True)
        tools = [h["tool"] for h in summary["history"]]
        self.assertIn("amass", tools)
        self.assertEqual(len(g.nodes_by_type("subdomain")), 1)

    def test_broad_intrusive_needs_authorization(self):
        g = _domain_graph()
        summary = run_loop(g, REGISTRY, SimulatedExecutor(self._canned()),
                           max_rounds=6, authorized=False, enrich_cve=False,
                           broad=True)
        self.assertNotIn("masscan", [h["tool"] for h in summary["history"]])

    def test_broad_intrusive_runs_when_authorized(self):
        g = _domain_graph()
        summary = run_loop(g, REGISTRY, SimulatedExecutor(self._canned()),
                           max_rounds=8, authorized=True, enrich_cve=False,
                           broad=True)
        self.assertIn("masscan", [h["tool"] for h in summary["history"]])

    def test_feed_lines_written(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        feed = os.path.join(d, "feed.log")
        g = _domain_graph()
        run_loop(g, REGISTRY, SimulatedExecutor(self._canned()),
                 max_rounds=6, authorized=False, enrich_cve=False,
                 broad=True, feed_path=feed)
        self.assertTrue(os.path.isfile(feed))
        text = open(feed).read()
        self.assertIn("amass", text)
        self.assertIn("round", text)


if __name__ == "__main__":
    unittest.main()
