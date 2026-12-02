import sys
import unittest
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parents[1]
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402
from redteam import skills_index as si  # noqa: E402
from redteam.suggest import suggest_skills  # noqa: E402


class RedteamBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = si.load_index()

    def test_index_loads(self):
        self.assertGreaterEqual(len(self.index), 70)
        for s in self.index:
            self.assertIn("name", s)
            self.assertIn("category", s)
            self.assertTrue(s.get("abs_path"))

    def test_categories_filter(self):
        web = si.skills_for_categories(["web"], index=self.index, limit=5)
        self.assertTrue(web)
        self.assertTrue(all(s["category"] == "web" for s in web))
        self.assertLessEqual(len(web), 5)

    def test_http_service_gets_web_skill(self):
        node = {"id": "service:10.0.0.10:443", "type": "service",
                "label": "https / nginx 1.18", "scope": "in",
                "props": {"port": 443, "product": "nginx"}}
        picks = si.skills_for_node(node, index=self.index, limit=6)
        self.assertTrue(any(s["category"] in ("web", "api", "auth") for s in picks))

    def test_sqli_finding_ranks_sqli_first(self):
        node = {"id": "finding:x", "type": "finding", "scope": "in",
                "props": {"vuln_class": "sqli", "cwe": "CWE-89",
                          "severity": "high", "status": "unconfirmed"}}
        picks = si.skills_for_node(node, index=self.index, limit=6)
        self.assertTrue(picks)
        self.assertIn("sqli", picks[0]["name"].lower())

    def test_ad_host_gets_ad_skill(self):
        # credential nodes map toward active-directory/auth/post-exploitation
        node = {"id": "credential:admin@dc", "type": "credential", "scope": "in",
                "props": {"user": "admin"}}
        picks = si.skills_for_node(node, index=self.index, limit=6)
        self.assertTrue(any(s["category"] in ("active-directory", "auth", "post-exploitation")
                            for s in picks))

    def test_suggest_on_small_graph(self):
        g = Graph("demo.example.com")
        g.upsert_node({"id": "host:10.0.0.10", "type": "host", "scope": "in", "label": "10.0.0.10"})
        g.upsert_node({"id": "service:10.0.0.10:443", "type": "service", "scope": "in",
                       "label": "https / nginx", "props": {"port": 443}})
        g.upsert_node({"id": "finding:sqli-1", "type": "finding", "scope": "in",
                       "label": "SQLi", "props": {"vuln_class": "sqli", "cwe": "CWE-89",
                                                   "severity": "high", "status": "unconfirmed"}})
        rows = suggest_skills(g, index=self.index, per_node=4)
        ids = {r["node_id"] for r in rows}
        self.assertIn("service:10.0.0.10:443", ids)
        self.assertIn("finding:sqli-1", ids)


if __name__ == "__main__":
    unittest.main()
