#!/usr/bin/env python3
"""Ingest API endpoints declared in specs (OpenAPI/Swagger JSON & YAML,
Postman collections, GraphQL SDL/introspection) into endpoint graph nodes.

Standard library only. For YAML specs we don't require a real YAML parser —
we do a tolerant regex-based extraction of `paths:` / route / method keys,
which is good enough for the common 2-space-indented OpenAPI YAML shape.

Usage (from platform/):
    python3 -m endpoints.spec_ingest --spec openapi.json --spec collection.json --graph g.json --write
    python3 -m endpoints.spec_ingest --dir ./specs --graph g.json --write
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")


def _norm_path(path):
    """Normalize a path so it always starts with exactly one '/'."""
    if not path:
        return "/"
    path = str(path).strip()
    if not path.startswith("/"):
        path = "/" + path
    # Collapse duplicate slashes from base + path concatenation.
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/") or "/"
    return path


def _join(base, path):
    base = (base or "").strip()
    if not base or base == "/":
        return _norm_path(path)
    if not base.startswith("/"):
        base = "/" + base
    base = base.rstrip("/")
    return _norm_path(base + "/" + str(path).lstrip("/"))


def _make_node(method, path, source, service, spec, source_tool="spec-ingest",
                extra_props=None):
    method = (method or "ANY").upper()
    path = _norm_path(path)
    props = {
        "method": method,
        "path": path,
        "source": source,
        "service": service,
        "spec": spec,
    }
    if extra_props:
        props.update(extra_props)
    node_id = "endpoint:{} {}".format(method, path)
    return {
        "id": node_id,
        "type": "endpoint",
        "label": "{} {}".format(method, path),
        "scope": "unknown",
        "props": props,
        "source_tool": source_tool,
    }


def _dedupe(nodes):
    out = {}
    for n in nodes:
        out[n["id"]] = n
    return list(out.values())


# ---------------------------------------------------------------------------
# OpenAPI / Swagger (JSON or dict)
# ---------------------------------------------------------------------------
def _openapi_base_path(spec):
    if "basePath" in spec:  # Swagger 2.0
        return spec.get("basePath") or ""
    servers = spec.get("servers")  # OpenAPI 3.x
    if isinstance(servers, list) and servers:
        url = servers[0].get("url") if isinstance(servers[0], dict) else None
        if url:
            parsed = urlparse(url)
            if parsed.path and parsed.path != "/":
                return parsed.path
            if not parsed.scheme and not parsed.netloc:
                # relative server url, e.g. "/api/v2"
                return url
    return ""


def _openapi_from_dict(spec, service_label, spec_label):
    nodes = []
    base = _openapi_base_path(spec)
    title = (spec.get("info") or {}).get("title") if isinstance(spec.get("info"), dict) else None
    service = title or service_label
    paths = spec.get("paths") or {}
    for route, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        full_path = _join(base, route)
        for m, operation in methods.items():
            if m.lower() not in HTTP_METHODS:
                continue
            extra = {}
            if isinstance(operation, dict):
                if operation.get("operationId"):
                    extra["operation"] = operation["operationId"]
                if operation.get("summary"):
                    extra["summary"] = operation["summary"]
            nodes.append(_make_node(m, full_path, "openapi", service, spec_label,
                                     extra_props=extra))
    return nodes


def _openapi_from_yaml_text(text, service_label, spec_label):
    """Tolerant regex extraction of paths+methods from an OpenAPI YAML doc.

    We don't parse full YAML. We locate the `paths:` block, then scan for
    route keys at the first indent level under it (e.g. "  /users:") and
    HTTP-method keys indented one level further (e.g. "    get:").
    """
    nodes = []

    # Try to recover a basePath/servers url with simple regexes first.
    base = ""
    m = re.search(r'^basePath:\s*["\']?([^"\'\n#]+)', text, re.MULTILINE)
    if m:
        base = m.group(1).strip()
    else:
        srv = re.search(r'^servers:\s*\n(?:\s*-\s*url:\s*["\']?([^"\'\n#]+))', text, re.MULTILINE)
        if srv:
            url = srv.group(1).strip()
            parsed = urlparse(url)
            base = parsed.path if (parsed.path and parsed.path != "/") else (
                url if not parsed.scheme else "")

    title = None
    ti = re.search(r'^title:\s*["\']?([^"\'\n#]+)', text, re.MULTILINE)
    if ti:
        title = ti.group(1).strip()
    service = title or service_label

    lines = text.splitlines()
    # Find the "paths:" top-level block.
    paths_start = None
    paths_indent = None
    for i, line in enumerate(lines):
        stripped = line.rstrip()
        if re.match(r'^paths:\s*$', stripped):
            paths_start = i
            paths_indent = len(line) - len(line.lstrip(" "))
            break
    if paths_start is None:
        return nodes

    route_indent = None
    current_route = None
    for line in lines[paths_start + 1:]:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        # End of the paths: block once we dedent back to <= its own indent.
        if indent <= paths_indent and line.strip() and not line.strip().startswith("#"):
            break

        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        route_match = re.match(r'^(/[^\s:]*):\s*$', stripped)
        method_match = re.match(r'^(get|post|put|patch|delete|head|options|trace):', stripped,
                                 re.IGNORECASE)

        if route_match and (route_indent is None or indent <= route_indent or
                             route_indent is None):
            # A new route key — but only treat it as a route if its indent
            # is shallower than or equal to the first route we saw, OR this
            # is the very first route.
            if route_indent is None:
                route_indent = indent
            if indent == route_indent:
                current_route = route_match.group(1)
                continue

        if method_match and current_route and indent > route_indent:
            method = method_match.group(1).lower()
            full_path = _join(base, current_route)
            nodes.append(_make_node(method, full_path, "openapi", service, spec_label))

    return nodes


def ingest_openapi(path_or_obj):
    """Ingest an OpenAPI/Swagger spec given as a dict, a JSON file path, or a
    YAML file path. Returns {"nodes": [...], "edges": []}."""
    if isinstance(path_or_obj, dict):
        nodes = _openapi_from_dict(path_or_obj, "openapi-spec", "<inline>")
        return {"nodes": _dedupe(nodes), "edges": []}

    p = str(path_or_obj)
    spec_label = p
    text = Path(p).read_text(encoding="utf-8", errors="replace")
    stripped = text.lstrip()
    is_json = stripped.startswith("{") or stripped.startswith("[")
    if not is_json:
        try:
            json.loads(text)
            is_json = True
        except Exception:
            is_json = False

    if is_json:
        spec = json.loads(text)
        service_label = os.path.basename(p)
        nodes = _openapi_from_dict(spec, service_label, spec_label)
    else:
        service_label = os.path.basename(p)
        nodes = _openapi_from_yaml_text(text, service_label, spec_label)

    return {"nodes": _dedupe(nodes), "edges": []}


# ---------------------------------------------------------------------------
# Postman v2 collections
# ---------------------------------------------------------------------------
def _postman_url_to_path(url):
    if url is None:
        return "/"
    if isinstance(url, str):
        parsed = urlparse(url)
        return parsed.path or "/"
    if isinstance(url, dict):
        path_parts = url.get("path")
        if isinstance(path_parts, list) and path_parts:
            return "/" + "/".join(str(p) for p in path_parts)
        raw = url.get("raw")
        if raw:
            parsed = urlparse(raw)
            return parsed.path or "/"
    return "/"


def _postman_walk(items, service, spec_label, nodes):
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if "item" in item and isinstance(item["item"], list):
            _postman_walk(item["item"], service, spec_label, nodes)
            continue
        request = item.get("request")
        if isinstance(request, dict):
            method = request.get("method", "GET")
            path = _postman_url_to_path(request.get("url"))
            extra = {}
            if item.get("name"):
                extra["operation"] = item["name"]
            nodes.append(_make_node(method, path, "postman", service, spec_label,
                                     extra_props=extra))


def ingest_postman(path_or_obj):
    """Ingest a Postman v2 collection given as a dict or JSON file path."""
    if isinstance(path_or_obj, dict):
        collection = path_or_obj
        spec_label = "<inline>"
    else:
        spec_label = str(path_or_obj)
        with open(spec_label, "r", encoding="utf-8") as fh:
            collection = json.load(fh)

    info = collection.get("info") or {}
    service = info.get("name") or (os.path.basename(spec_label) if spec_label != "<inline>"
                                    else "postman-collection")
    nodes = []
    _postman_walk(collection.get("item"), service, spec_label, nodes)
    return {"nodes": _dedupe(nodes), "edges": []}


# ---------------------------------------------------------------------------
# GraphQL (SDL text or introspection JSON)
# ---------------------------------------------------------------------------
def _graphql_from_sdl(text, service, spec_label):
    nodes = []
    # Match `type Query { ... }` / `type Mutation { ... }` blocks (including
    # `extend type`), tolerant of nested braces via a simple brace-depth scan.
    for kind in ("Query", "Mutation", "Subscription"):
        for m in re.finditer(r'(?:extend\s+)?type\s+' + kind + r'\s*\{', text):
            start = m.end()
            depth = 1
            i = start
            while i < len(text) and depth > 0:
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                i += 1
            block = text[start:i - 1]
            for field_m in re.finditer(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))?\s*:',
                                        block, re.MULTILINE):
                op_name = field_m.group(1)
                if op_name.startswith("#"):
                    continue
                nodes.append(_make_node(
                    "POST", "/graphql", "graphql", service, spec_label,
                    extra_props={"operation": op_name, "operation_type": kind.lower()}))
                node = nodes[-1]
                node["id"] = "endpoint:POST /graphql#{}".format(op_name)
                node["label"] = "POST /graphql#{}".format(op_name)
    return nodes


def _graphql_from_introspection(data, service, spec_label):
    nodes = []
    schema = data.get("data", {}).get("__schema") if "data" in data else data.get("__schema")
    if not schema:
        return nodes
    types_by_name = {t.get("name"): t for t in (schema.get("types") or [])}

    def fields_for(root_key, op_type):
        root = schema.get(root_key)
        if not root or not root.get("name"):
            return
        t = types_by_name.get(root["name"])
        if not t:
            return
        for f in (t.get("fields") or []):
            name = f.get("name")
            if not name:
                continue
            node = _make_node("POST", "/graphql", "graphql", service, spec_label,
                               extra_props={"operation": name, "operation_type": op_type})
            node["id"] = "endpoint:POST /graphql#{}".format(name)
            node["label"] = "POST /graphql#{}".format(name)
            nodes.append(node)

    fields_for("queryType", "query")
    fields_for("mutationType", "mutation")
    fields_for("subscriptionType", "subscription")
    return nodes


def ingest_graphql(path):
    """Ingest a GraphQL SDL (.graphql/.gql) file or an introspection JSON
    file. Returns {"nodes": [...], "edges": []}."""
    spec_label = str(path)
    text = Path(spec_label).read_text(encoding="utf-8", errors="replace")
    service = os.path.basename(spec_label)

    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(text)
            nodes = _graphql_from_introspection(data, service, spec_label)
            return {"nodes": _dedupe(nodes), "edges": []}
        except Exception:
            pass

    nodes = _graphql_from_sdl(text, service, spec_label)
    return {"nodes": _dedupe(nodes), "edges": []}


# ---------------------------------------------------------------------------
# Dispatch by extension/content
# ---------------------------------------------------------------------------
def _sniff_json_kind(text):
    try:
        data = json.loads(text)
    except Exception:
        return None, None
    if isinstance(data, dict):
        if "swagger" in data or "openapi" in data:
            return "openapi", data
        if "info" in data and "item" in data:
            return "postman", data
        if "__schema" in data or ("data" in data and isinstance(data.get("data"), dict)
                                   and "__schema" in data["data"]):
            return "graphql", data
        if "paths" in data:
            return "openapi", data
    return None, data


def ingest_path(path):
    """Dispatch a single spec file to the right ingester based on its
    extension and, for .json, a content sniff."""
    p = str(path)
    ext = os.path.splitext(p)[1].lower()

    if ext in (".yaml", ".yml"):
        return ingest_openapi(p)
    if ext in (".graphql", ".gql"):
        return ingest_graphql(p)
    if ext == ".json":
        text = Path(p).read_text(encoding="utf-8", errors="replace")
        kind, data = _sniff_json_kind(text)
        if kind == "postman":
            return ingest_postman(p)
        if kind == "graphql":
            return ingest_graphql(p)
        # Default JSON fallback: openapi/swagger (also handles unknown shape).
        return ingest_openapi(p)

    # Unknown extension: best-effort sniff by content.
    text = Path(p).read_text(encoding="utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        kind, data = _sniff_json_kind(text)
        if kind == "postman":
            return ingest_postman(p)
        if kind == "graphql":
            return ingest_graphql(p)
        return ingest_openapi(p)
    if re.search(r'^\s*type\s+(Query|Mutation)\b', text, re.MULTILINE):
        return ingest_graphql(p)
    return ingest_openapi(p)


SPEC_EXTENSIONS = (".json", ".yaml", ".yml", ".graphql", ".gql")


def _scan_dir(dirpath):
    found = []
    for root, _dirs, files in os.walk(dirpath):
        for name in files:
            if os.path.splitext(name)[1].lower() in SPEC_EXTENSIONS:
                found.append(os.path.join(root, name))
    return sorted(found)


def _main():
    ap = argparse.ArgumentParser(description="Ingest API endpoints from specs into the graph.")
    ap.add_argument("--spec", action="append", default=[],
                     help="Spec file (OpenAPI JSON/YAML, Postman JSON, GraphQL SDL/JSON). "
                          "Repeatable.")
    ap.add_argument("--dir", default=None, help="Directory to scan for spec files.")
    ap.add_argument("--graph", default=None, help="Engagement graph JSON to merge into.")
    ap.add_argument("--write", action="store_true", help="Write the merged graph back to --graph.")
    args = ap.parse_args()

    spec_files = list(args.spec)
    if args.dir:
        spec_files.extend(_scan_dir(args.dir))

    if not spec_files:
        print("No spec files given (use --spec and/or --dir).")
        return

    graph = None
    if args.graph and os.path.exists(args.graph):
        graph = Graph.load(args.graph)
    elif args.graph:
        graph = Graph(target=os.path.basename(args.graph))

    total = 0
    for sf in spec_files:
        try:
            result = ingest_path(sf)
        except Exception as exc:  # pragma: no cover - best-effort CLI
            print("  !! {}: failed to ingest ({})".format(sf, exc))
            continue
        count = len(result.get("nodes", []))
        total += count
        print("{}: {} endpoint(s)".format(sf, count))
        if graph is not None:
            graph.merge(result)

    print("TOTAL: {} endpoint(s) from {} spec(s)".format(total, len(spec_files)))

    if graph is not None and args.write and args.graph:
        graph.save(args.graph)
        print("Merged into graph: {}".format(args.graph))


if __name__ == "__main__":
    _main()
