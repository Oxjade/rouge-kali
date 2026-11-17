#!/usr/bin/env python3
"""Tests for the local-binary RE flow (localre).

Uses a real ELF (/bin/ls) with the installed static tools (file/readelf/
objdump/strings). No sample is ever executed. Run from platform/:

    python3 -m unittest test_localre
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

import localre
from core.graph import Graph


@unittest.skipUnless(os.path.exists("/bin/ls"), "needs /bin/ls")
class TestLocalRe(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.state)

    def test_analyze_elf(self):
        result, outdir = localre.analyze("/bin/ls", Path(self.state) / "ls")
        nodes = {n["id"]: n for n in result["nodes"]}
        self.assertIn("artifact:binary:ls", nodes)
        b = nodes["artifact:binary:ls"]
        self.assertEqual(b["type"], "artifact")
        self.assertEqual(b["props"]["kind"], "ELF")
        self.assertTrue(b["props"]["sha256"])
        self.assertGreater(b["props"]["size"], 0)

        self.assertIn("finding:static:ls", nodes)
        f = nodes["finding:static:ls"]
        self.assertEqual(f["type"], "finding")
        self.assertEqual(f["props"]["severity"], "info")
        self.assertEqual(f["props"]["status"], "confirmed")

        self.assertIn({"source": "finding:static:ls",
                       "target": "artifact:binary:ls", "rel": "derived-from"},
                      result["edges"])

        # At least one tool artifact (readelf/objdump/strings) was captured,
        # and its output file exists under the state dir.
        art = [n for n in result["nodes"]
               if n["type"] == "artifact" and n["id"] != "artifact:binary:ls"]
        self.assertTrue(art, "expected at least one tool artifact")
        for a in art:
            self.assertTrue(Path(a["props"]["output"]).is_file())

        g = Graph(target="ls")
        g.merge(result)
        self.assertIn("artifact:binary:ls", g.nodes)

    def test_cli_writes_graph(self):
        graph_path = Path(self.state) / "g.json"
        rc = localre.main(["--bin", "/bin/ls", "--graph", str(graph_path),
                           "--state-dir", self.state])
        self.assertEqual(rc, 0)
        self.assertTrue(graph_path.is_file())
        g = Graph.load(str(graph_path))
        self.assertIn("finding:static:ls", g.nodes)


if __name__ == "__main__":
    unittest.main()
