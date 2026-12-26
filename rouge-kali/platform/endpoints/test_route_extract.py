"""Unit tests for endpoints.route_extract (no network)."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# Make `core` importable when run as `python3 -m unittest endpoints.test_route_extract`
# from the platform/ directory.
_PLATFORM_DIR = Path(__file__).resolve().parent.parent
if str(_PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(_PLATFORM_DIR))

from core.graph import Graph  # noqa: E402
from endpoints.route_extract import extract_routes  # noqa: E402


class TestRouteExtract(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="route-extract-test-"))

        # --- svc-a: Express router + NestJS controller ---
        svc_a = self.tmp / "svc-a"
        svc_a.mkdir(parents=True)
        (svc_a / "routes.js").write_text(
            "const router = require('express').Router();\n"
            "router.get('/api/a/users', (req, res) => { res.json([]); });\n"
            "module.exports = router;\n"
        )
        (svc_a / "widgets.controller.ts").write_text(
            "import { Controller, Get, Post } from '@nestjs/common';\n\n"
            "@Controller('widgets')\n"
            "export class WidgetsController {\n"
            "  @Get('list')\n"
            "  list() { return []; }\n\n"
            "  @Post()\n"
            "  create() { return {}; }\n"
            "}\n"
        )

        # --- svc-b: FastAPI + Flask + Go gin ---
        svc_b = self.tmp / "svc-b"
        svc_b.mkdir(parents=True)
        (svc_b / "main.py").write_text(
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.post('/api/b/pay')\n"
            "def pay():\n"
            "    return {}\n"
        )
        (svc_b / "app.py").write_text(
            "from flask import Flask\n"
            "app = Flask(__name__)\n\n"
            '@app.route("/api/b/items", methods=["PUT"])\n'
            "def items():\n"
            "    return {}\n"
        )
        (svc_b / "main.go").write_text(
            "package main\n\n"
            "import \"github.com/gin-gonic/gin\"\n\n"
            "func main() {\n"
            "\tr := gin.Default()\n"
            "\tr.GET(\"/healthz\", healthHandler)\n"
            "\tr.Run()\n"
            "}\n"
        )

        # Noise that should be skipped entirely.
        skip_dir = self.tmp / "svc-a" / "node_modules" / "lib"
        skip_dir.mkdir(parents=True)
        (skip_dir / "ignored.js").write_text(
            "router.get('/should/not/appear', () => {});\n"
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_express_route_found(self):
        result = extract_routes(self.tmp)
        ids = {n["id"] for n in result["nodes"]}
        self.assertIn("endpoint:GET /api/a/users", ids)
        node = next(n for n in result["nodes"] if n["id"] == "endpoint:GET /api/a/users")
        self.assertEqual(node["props"]["method"], "GET")
        self.assertEqual(node["props"]["path"], "/api/a/users")
        self.assertEqual(node["props"]["service"], "svc-a")
        self.assertEqual(node["props"]["framework"], "express")
        self.assertEqual(node["type"], "endpoint")
        self.assertEqual(node["scope"], "unknown")
        self.assertEqual(node["source_tool"], "route-extract")

    def test_nestjs_controller_prefix_combined(self):
        result = extract_routes(self.tmp)
        ids = {n["id"] for n in result["nodes"]}
        # @Controller('widgets') + @Get('list') => /widgets/list
        self.assertIn("endpoint:GET /widgets/list", ids)
        # @Controller('widgets') + @Post() (no path) => /widgets
        self.assertIn("endpoint:POST /widgets", ids)
        node = next(n for n in result["nodes"] if n["id"] == "endpoint:GET /widgets/list")
        self.assertEqual(node["props"]["service"], "svc-a")
        self.assertEqual(node["props"]["framework"], "nestjs")

    def test_fastapi_route_found(self):
        result = extract_routes(self.tmp)
        ids = {n["id"] for n in result["nodes"]}
        self.assertIn("endpoint:POST /api/b/pay", ids)
        node = next(n for n in result["nodes"] if n["id"] == "endpoint:POST /api/b/pay")
        self.assertEqual(node["props"]["service"], "svc-b")
        self.assertEqual(node["props"]["framework"], "fastapi")

    def test_flask_methods_list_produces_right_method(self):
        result = extract_routes(self.tmp)
        ids = {n["id"] for n in result["nodes"]}
        self.assertIn("endpoint:PUT /api/b/items", ids)
        # GET must NOT be emitted since methods=["PUT"] was explicit.
        self.assertNotIn("endpoint:GET /api/b/items", ids)
        node = next(n for n in result["nodes"] if n["id"] == "endpoint:PUT /api/b/items")
        self.assertEqual(node["props"]["framework"], "flask")
        self.assertEqual(node["props"]["service"], "svc-b")

    def test_go_gin_route_found(self):
        result = extract_routes(self.tmp)
        ids = {n["id"] for n in result["nodes"]}
        self.assertIn("endpoint:GET /healthz", ids)
        node = next(n for n in result["nodes"] if n["id"] == "endpoint:GET /healthz")
        self.assertEqual(node["props"]["service"], "svc-b")
        self.assertEqual(node["props"]["framework"], "gin")

    def test_node_modules_is_skipped(self):
        result = extract_routes(self.tmp)
        ids = {n["id"] for n in result["nodes"]}
        self.assertNotIn("endpoint:GET /should/not/appear", ids)

    def test_dedup_by_id(self):
        # Re-declare the same express route in another file under svc-a;
        # extract_routes must still emit exactly one node for that id.
        svc_a = self.tmp / "svc-a"
        (svc_a / "routes_dup.js").write_text(
            "router.get('/api/a/users', (req, res) => { res.json([]); });\n"
        )
        result = extract_routes(self.tmp)
        matches = [n for n in result["nodes"] if n["id"] == "endpoint:GET /api/a/users"]
        self.assertEqual(len(matches), 1)

    def test_node_shape_matches_contract(self):
        result = extract_routes(self.tmp)
        self.assertIn("nodes", result)
        self.assertIn("edges", result)
        self.assertEqual(result["edges"], [])
        for node in result["nodes"]:
            self.assertTrue(node["id"].startswith("endpoint:"))
            self.assertEqual(node["type"], "endpoint")
            self.assertEqual(node["scope"], "unknown")
            self.assertEqual(node["source_tool"], "route-extract")
            props = node["props"]
            for key in ("method", "path", "source", "service", "framework", "file", "line"):
                self.assertIn(key, props)
            self.assertEqual(props["source"], "source-route")
            self.assertTrue(props["path"].startswith("/"))
            self.assertIsInstance(props["line"], int)

    def test_graph_merge_accepts_result(self):
        result = extract_routes(self.tmp)
        graph = Graph(target="test-target")
        graph.merge(result)  # must not raise
        endpoint_nodes = graph.nodes_by_type("endpoint")
        self.assertEqual(len(endpoint_nodes), len(result["nodes"]))
        ids = {n["id"] for n in endpoint_nodes}
        self.assertIn("endpoint:GET /api/a/users", ids)
        self.assertIn("endpoint:POST /api/b/pay", ids)
        self.assertIn("endpoint:PUT /api/b/items", ids)
        self.assertIn("endpoint:GET /healthz", ids)


if __name__ == "__main__":
    unittest.main()
