#!/usr/bin/env python3
"""Unit tests for endpoint ingesters (spec_ingest.py, js_mine.py). No network.

Run from platform/ with:  python3 -m unittest endpoints.test_spec_ingest
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

try:
    from endpoints import spec_ingest, js_mine
except ImportError:  # pragma: no cover - fallback for direct invocation
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import spec_ingest, js_mine  # type: ignore

from core.graph import Graph


OPENAPI3_JSON = {
    "openapi": "3.0.0",
    "info": {"title": "Widgets API"},
    "servers": [{"url": "https://api.example.com/v2"}],
    "paths": {
        "/widgets": {
            "get": {"operationId": "listWidgets"},
            "post": {"operationId": "createWidget"},
        },
        "/widgets/{id}": {
            "get": {"operationId": "getWidget"},
        },
    },
}

SWAGGER2_JSON = {
    "swagger": "2.0",
    "info": {"title": "Legacy API"},
    "basePath": "/api/v1",
    "paths": {
        "/orders": {
            "get": {"operationId": "listOrders"},
        },
    },
}

OPENAPI_YAML = """\
openapi: 3.0.0
info:
  title: Tiny YAML API
basePath: /svc
paths:
  /things:
    get:
      summary: list things
    post:
      summary: create a thing
  /things/{id}:
    delete:
      summary: remove a thing
"""

POSTMAN_COLLECTION = {
    "info": {"name": "My Collection"},
    "item": [
        {
            "name": "List Users",
            "request": {
                "method": "GET",
                "url": {"raw": "https://host/api/users", "path": ["api", "users"]},
            },
        },
        {
            "name": "Folder",
            "item": [
                {
                    "name": "Pay",
                    "request": {
                        "method": "POST",
                        "url": {"raw": "https://host/api/v2/pay",
                                "path": ["api", "v2", "pay"]},
                    },
                }
            ],
        },
    ],
}

GRAPHQL_SDL = """\
type Query {
  users: [User]
  user(id: ID!): User
}

type Mutation {
  createUser(name: String!): User
}

type User {
  id: ID!
  name: String
}
"""

JS_BLOB = """
function loadUsers() {
  return fetch('/api/users').then(r => r.json());
}

function pay(amount) {
  return axios.post('/api/v2/pay', {amount: amount});
}
"""


class OpenAPITests(unittest.TestCase):
    def test_openapi3_dict_with_base_path(self):
        result = spec_ingest.ingest_openapi(OPENAPI3_JSON)
        ids = {n["id"]: n for n in result["nodes"]}

        self.assertIn("endpoint:GET /v2/widgets", ids)
        self.assertIn("endpoint:POST /v2/widgets", ids)
        self.assertIn("endpoint:GET /v2/widgets/{id}", ids)

        node = ids["endpoint:GET /v2/widgets"]
        self.assertEqual(node["type"], "endpoint")
        self.assertEqual(node["props"]["method"], "GET")
        self.assertEqual(node["props"]["path"], "/v2/widgets")
        self.assertEqual(node["props"]["source"], "openapi")
        self.assertEqual(node["props"]["service"], "Widgets API")
        self.assertEqual(node["source_tool"], "spec-ingest")

    def test_swagger2_dict_with_base_path(self):
        result = spec_ingest.ingest_openapi(SWAGGER2_JSON)
        ids = {n["id"]: n for n in result["nodes"]}
        self.assertIn("endpoint:GET /api/v1/orders", ids)
        node = ids["endpoint:GET /api/v1/orders"]
        self.assertEqual(node["props"]["path"], "/api/v1/orders")
        self.assertEqual(node["props"]["source"], "openapi")

    def test_openapi_yaml_tolerant_parse(self):
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            fh.write(OPENAPI_YAML)
            path = fh.name
        try:
            result = spec_ingest.ingest_openapi(path)
        finally:
            os.unlink(path)

        ids = {n["id"]: n for n in result["nodes"]}
        self.assertIn("endpoint:GET /svc/things", ids)
        self.assertIn("endpoint:POST /svc/things", ids)
        self.assertIn("endpoint:DELETE /svc/things/{id}", ids)
        for node in ids.values():
            self.assertEqual(node["props"]["source"], "openapi")

    def test_json_file_path_dispatch(self):
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(OPENAPI3_JSON, fh)
            path = fh.name
        try:
            result = spec_ingest.ingest_path(path)
        finally:
            os.unlink(path)
        ids = [n["id"] for n in result["nodes"]]
        self.assertIn("endpoint:GET /v2/widgets", ids)


class PostmanTests(unittest.TestCase):
    def test_postman_collection(self):
        result = spec_ingest.ingest_postman(POSTMAN_COLLECTION)
        ids = {n["id"]: n for n in result["nodes"]}

        self.assertIn("endpoint:GET /api/users", ids)
        self.assertIn("endpoint:POST /api/v2/pay", ids)

        node = ids["endpoint:GET /api/users"]
        self.assertEqual(node["type"], "endpoint")
        self.assertEqual(node["props"]["source"], "postman")
        self.assertEqual(node["props"]["method"], "GET")

        pay = ids["endpoint:POST /api/v2/pay"]
        self.assertEqual(pay["props"]["method"], "POST")

    def test_ingest_path_dispatch_for_postman_json(self):
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(POSTMAN_COLLECTION, fh)
            path = fh.name
        try:
            result = spec_ingest.ingest_path(path)
        finally:
            os.unlink(path)
        ids = [n["id"] for n in result["nodes"]]
        self.assertIn("endpoint:GET /api/users", ids)


class GraphQLTests(unittest.TestCase):
    def test_sdl_one_node_per_operation(self):
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".graphql", delete=False, encoding="utf-8") as fh:
            fh.write(GRAPHQL_SDL)
            path = fh.name
        try:
            result = spec_ingest.ingest_graphql(path)
        finally:
            os.unlink(path)

        ids = {n["id"]: n for n in result["nodes"]}
        self.assertIn("endpoint:POST /graphql#users", ids)
        self.assertIn("endpoint:POST /graphql#user", ids)
        self.assertIn("endpoint:POST /graphql#createUser", ids)

        # exactly one node per operation (3 fields across Query+Mutation)
        self.assertEqual(len(result["nodes"]), 3)

        users = ids["endpoint:POST /graphql#users"]
        self.assertEqual(users["props"]["method"], "POST")
        self.assertEqual(users["props"]["path"], "/graphql")
        self.assertEqual(users["props"]["source"], "graphql")
        self.assertEqual(users["props"]["operation"], "users")

        create = ids["endpoint:POST /graphql#createUser"]
        self.assertEqual(create["props"]["operation_type"], "mutation")

    def test_ingest_path_dispatch_for_graphql(self):
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".gql", delete=False, encoding="utf-8") as fh:
            fh.write(GRAPHQL_SDL)
            path = fh.name
        try:
            result = spec_ingest.ingest_path(path)
        finally:
            os.unlink(path)
        ids = [n["id"] for n in result["nodes"]]
        self.assertIn("endpoint:POST /graphql#users", ids)


class JSMineTests(unittest.TestCase):
    def test_finds_fetch_and_axios_post(self):
        result = js_mine.mine_js(JS_BLOB)
        ids = {n["id"]: n for n in result["nodes"]}

        self.assertIn("endpoint:ANY /api/users", ids)
        self.assertIn("endpoint:POST /api/v2/pay", ids)

        users = ids["endpoint:ANY /api/users"]
        self.assertEqual(users["type"], "endpoint")
        self.assertEqual(users["props"]["source"], "js-bundle")
        self.assertEqual(users["source_tool"], "js-mine")

        pay = ids["endpoint:POST /api/v2/pay"]
        self.assertEqual(pay["props"]["method"], "POST")
        self.assertEqual(pay["props"]["source"], "js-bundle")

    def test_mine_file_sets_spec_to_filename(self):
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".js", delete=False, encoding="utf-8") as fh:
            fh.write(JS_BLOB)
            path = fh.name
        try:
            result = js_mine.mine_file(path)
        finally:
            os.unlink(path)
        ids = [n["id"] for n in result["nodes"]]
        self.assertIn("endpoint:POST /api/v2/pay", ids)
        for node in result["nodes"]:
            self.assertEqual(node["props"]["spec"], path)

    def test_resolves_relative_paths_against_base(self):
        result = js_mine.mine_js("fetch('/api/ping')", base="https://svc.internal:8080")
        ids = {n["id"]: n for n in result["nodes"]}
        self.assertIn("endpoint:ANY /api/ping", ids)
        node = ids["endpoint:ANY /api/ping"]
        self.assertEqual(node["props"]["resolved_url"], "https://svc.internal:8080/api/ping")


class GraphMergeTests(unittest.TestCase):
    def test_graph_accepts_all_ingester_outputs(self):
        graph = Graph(target="unit-test")

        graph.merge(spec_ingest.ingest_openapi(OPENAPI3_JSON))
        graph.merge(spec_ingest.ingest_openapi(SWAGGER2_JSON))
        graph.merge(spec_ingest.ingest_postman(POSTMAN_COLLECTION))
        graph.merge(js_mine.mine_js(JS_BLOB))

        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".graphql", delete=False, encoding="utf-8") as fh:
            fh.write(GRAPHQL_SDL)
            gql_path = fh.name
        try:
            graph.merge(spec_ingest.ingest_graphql(gql_path))
        finally:
            os.unlink(gql_path)

        endpoint_nodes = graph.nodes_by_type("endpoint")
        self.assertGreaterEqual(len(endpoint_nodes), 9)

        for node in endpoint_nodes:
            self.assertTrue(node["id"].startswith("endpoint:"))
            self.assertIn("method", node["props"])
            self.assertIn("path", node["props"])
            self.assertIn("source", node["props"])
            self.assertIn(node["props"]["source"], ("openapi", "postman", "graphql", "js-bundle"))

        # De-dup by id: merging the same node twice shouldn't create duplicates.
        before = len(graph.nodes)
        graph.merge(spec_ingest.ingest_openapi(OPENAPI3_JSON))
        after = len(graph.nodes)
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
