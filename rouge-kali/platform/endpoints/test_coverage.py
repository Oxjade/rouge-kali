import sys
import unittest
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parents[1]
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402
from endpoints.coverage import endpoint_coverage, render_md  # noqa: E402


def _g():
    g = Graph("t")
    for eid in ("endpoint:GET /a", "endpoint:POST /b", "endpoint:GET /c"):
        g.upsert_node({"id": eid, "type": "endpoint", "scope": "unknown",
                       "label": eid, "props": {"method": eid.split()[0][9:],
                                                "path": eid.split(" ", 1)[1],
                                                "source": "source-route",
                                                "service": "svc"}})
    g.upsert_node({"id": "endpoint:GET /out", "type": "endpoint", "scope": "out",
                   "label": "x", "props": {"path": "/out"}})
    return g


class CoverageGateTests(unittest.TestCase):
    def test_covered_skipped_untested(self):
        g = _g()
        manifest = [
            {"phase": "test", "node": "endpoint:GET /a", "status": "ran"},
            {"phase": "test", "node": "endpoint:POST /b", "status": "skipped"},
            # /c has no test step -> untested
            {"phase": "probe", "node": "endpoint:GET /c", "status": "ran"},  # probe != test
        ]
        rep = endpoint_coverage(g, manifest)
        self.assertEqual(rep["total"], 3)            # out-of-scope endpoint excluded
        by = {r["id"]: r["coverage"] for r in rep["rows"]}
        self.assertEqual(by["endpoint:GET /a"], "covered")
        self.assertEqual(by["endpoint:POST /b"], "skipped-only")
        self.assertEqual(by["endpoint:GET /c"], "untested")
        self.assertFalse(rep["complete"])
        self.assertEqual(len(rep["gaps"]), 2)

    def test_complete_when_all_touched(self):
        g = _g()
        manifest = [{"phase": "test", "node": nid, "status": "ran"}
                    for nid in ("endpoint:GET /a", "endpoint:POST /b", "endpoint:GET /c")]
        rep = endpoint_coverage(g, manifest)
        self.assertTrue(rep["complete"])
        self.assertEqual(rep["covered"], 3)

    def test_dryrun_planned_counts_as_covered(self):
        g = _g()
        manifest = [{"phase": "test", "node": nid, "status": "planned"}
                    for nid in ("endpoint:GET /a", "endpoint:POST /b", "endpoint:GET /c")]
        rep = endpoint_coverage(g, manifest)
        self.assertTrue(rep["complete"])

    def test_render_md_lists_gaps(self):
        g = _g()
        rep = endpoint_coverage(g, [])  # nothing tested -> all gaps
        md = render_md(rep, "t")
        self.assertIn("INCOMPLETE", md)
        self.assertIn("endpoint:GET /a", md)


if __name__ == "__main__":
    unittest.main()
