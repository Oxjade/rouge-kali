#!/usr/bin/env python3
"""Unit tests for the nikto and sqlmap parsers.

Run from platform/ with:
    python3 -m unittest tools.parsers.test_more_parsers
"""
import json
import os
import shutil
import tempfile
import unittest

try:
    from tools.parsers import nikto, sqlmap
    from core.graph import Graph
except ImportError:  # pragma: no cover - direct invocation fallback
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.dirname(os.path.dirname(here)))
    from tools.parsers import nikto, sqlmap
    from core.graph import Graph


NIKTO_JSON = json.dumps([
    {
        "host": "https://web.example.com",
        "ip": "10.0.0.10",
        "port": "443",
        "vulnerabilities": [
            {"id": "999957", "OSVDB": "0", "method": "GET",
             "url": "/admin/", "msg": "Admin panel exposed"},
            {"id": "000123", "OSVDB": "877", "method": "GET",
             "url": "https://web.example.com/x",
             "msg": "X-Frame-Options header missing"},
        ],
    }
])

SQLMAP_LOG = """sqlmap identified the following injection point(s):
---
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind
    Payload: q=1 AND 1234=1234

    Type: time-based blind
    Title: MySQL time blind
    Payload: q=1 AND (SELECT(SLEEP(5)))
---
Target URL: https://shop.example.com/search?q=1
"""


class _Base(unittest.TestCase):
    def _write(self, content, suffix):
        fd, path = tempfile.mkstemp(suffix=suffix)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        self.addCleanup(os.remove, path)
        return path

    def _assert_shape(self, result):
        self.assertIsInstance(result.get("nodes"), list)
        self.assertIsInstance(result.get("edges"), list)
        for node in result["nodes"]:
            for key in ("id", "type", "label", "scope", "props", "source_tool"):
                self.assertIn(key, node)
        for edge in result["edges"]:
            for key in ("source", "target", "rel"):
                self.assertIn(key, edge)

    def _merge_ok(self, result):
        g = Graph(target="example.com")
        g.merge(result)
        return g


class TestNikto(_Base):
    def test_parse(self):
        result = nikto.parse(self._write(NIKTO_JSON, ".json"))
        self._assert_shape(result)
        ids = {n["id"]: n for n in result["nodes"]}
        self.assertEqual(len(ids), 2)
        self.assertIn("finding:nikto:0", ids)
        self.assertIn("finding:nikto:877", ids)
        f = ids["finding:nikto:877"]
        self.assertEqual(f["type"], "finding")
        self.assertEqual(f["props"]["status"], "unconfirmed")
        self.assertEqual(f["source_tool"], "nikto")
        # A relative URL becomes a full endpoint; an absolute one is kept.
        self.assertIn({"source": "finding:nikto:0",
                       "target": "endpoint:https://web.example.com/admin/",
                       "rel": "affects"}, result["edges"])
        self.assertIn({"source": "finding:nikto:877",
                       "target": "endpoint:https://web.example.com/x",
                       "rel": "affects"}, result["edges"])
        self._merge_ok(result)

    def test_bad_json_is_empty(self):
        result = nikto.parse(self._write("not json <<<", ".json"))
        self.assertEqual(result["nodes"], [])
        self.assertEqual(result["edges"], [])


class TestSqlmap(_Base):
    def test_parse_directory(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "log"), "w") as fh:
            fh.write(SQLMAP_LOG)
        result = sqlmap.parse(d)
        self._assert_shape(result)
        ids = {n["id"] for n in result["nodes"]}
        self.assertIn("finding:sqlmap:q:boolean-based-blind", ids)
        self.assertIn("finding:sqlmap:q:time-based-blind", ids)
        for node in result["nodes"]:
            self.assertEqual(node["type"], "finding")
            self.assertEqual(node["props"]["cwe"], "CWE-89")
            self.assertEqual(node["props"]["status"], "unconfirmed")
        self.assertIn({"source": "finding:sqlmap:q:boolean-based-blind",
                       "target": "endpoint:https://shop.example.com/search?q=1",
                       "rel": "affects"}, result["edges"])
        self._merge_ok(result)

    def test_no_injection_is_empty(self):
        result = sqlmap.parse(self._write("no injection points here\n", ".txt"))
        self.assertEqual(result["nodes"], [])


if __name__ == "__main__":
    unittest.main()
