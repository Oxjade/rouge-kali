import os
import sys
import tempfile
import unittest
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parents[1]
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402
from orchestrator.todo import EngagementTodo, todo_from_run  # noqa: E402


class TodoTests(unittest.TestCase):
    def test_add_is_idempotent(self):
        t = EngagementTodo("ex")
        t.add("Run nmap on host", item_id="a")
        t.add("Run nmap on host", item_id="a")
        self.assertEqual(len(t.items), 1)

    def test_mark_and_pending(self):
        t = EngagementTodo("ex")
        t.add("task one", item_id="one")
        t.add("task two", item_id="two")
        t.mark("one", "done")
        self.assertEqual([i["id"] for i in t.pending()], ["two"])
        self.assertFalse(t.is_complete())
        t.mark("two", "skipped", reason="out of scope")
        self.assertTrue(t.is_complete())

    def test_bad_status_raises(self):
        t = EngagementTodo("ex")
        t.add("x", item_id="x")
        with self.assertRaises(ValueError):
            t.mark("x", "nope")

    def test_roundtrip(self):
        t = EngagementTodo("ex")
        t.add("alpha", phase="recon", item_id="alpha")
        t.mark("alpha", "in_progress")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "todo.json")
            t.save(p)
            t2 = EngagementTodo.load(p)
            self.assertEqual(t2.target, "ex")
            self.assertEqual(t2.items[0]["status"], "in_progress")
            mdp = os.path.join(d, "todo.md")
            t.save_markdown(mdp)
            self.assertIn("[~] alpha", open(mdp).read())

    def test_from_run_marks_executed_done_and_unconfirmed_pending(self):
        g = Graph("shop.example.com")
        g.upsert_node({"id": "finding:f1", "type": "finding", "scope": "in",
                       "label": "possible SQLi",
                       "props": {"status": "unconfirmed", "severity": "high"}})
        summary = {"history": [{"tool": "nmap", "target": "10.0.0.1", "note": "2 services"}]}
        todo = todo_from_run(g, summary, target="shop.example.com")
        done = [i for i in todo.items if i["status"] == "done"]
        pend = [i for i in todo.items if i["status"] == "pending"]
        self.assertTrue(any("nmap" in i["what"] for i in done))
        self.assertTrue(any("Verify finding" in i["what"] for i in pend))


if __name__ == "__main__":
    unittest.main()
