#!/usr/bin/env python3
"""Mine API endpoints out of JS/HTML blobs (bundled frontend code) so that
routes only ever referenced from client-side fetch()/axios/XHR calls or route
tables still become endpoint graph nodes.

Standard library only; regex-based, deliberately tolerant/over-inclusive
rather than a real JS parser.

Usage (from platform/):
    python3 -m endpoints.js_mine --file app.bundle.js --base https://api.example.com --graph g.json --write
    python3 -m endpoints.js_mine --dir ./dist --graph g.json --write
"""

import argparse
import os
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402

# Path literals that look like API routes: "/api/...", "/v1/...", "/graphql",
# or a generic "/segment/segment" path (at least one slash past the root).
_PATH_LITERAL_RE = re.compile(
    r'''["'`](
        /(?:api|v[0-9]+|graphql|rest|rpc|gateway|internal|service|services)(?:/[A-Za-z0-9_\-\.\{\}:%$]*)*
        |
        /[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-\.\{\}:%$]*)+
    )["'`]'''
    , re.VERBOSE)

_ABSOLUTE_URL_RE = re.compile(r'''["'`](https?://[^\s"'`]+)["'`]''')

# Call sites that imply a method, e.g. axios.post('/x'), $.ajax({method:'PUT'...}),
# fetch(url, {method: 'DELETE'}).
_METHOD_CALL_RE = re.compile(
    r'\b(?:axios|http|api|client)\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*'
    r'["\'`]([^"\'`]+)["\'`]',
    re.IGNORECASE)

_METHOD_OPTION_RE = re.compile(
    r'''method\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]''',
    re.IGNORECASE)

_FETCH_CALL_RE = re.compile(
    r'\bfetch\s*\(\s*["\'`]([^"\'`]+)["\'`]\s*(?:,\s*(\{[^)]*?\}))?\s*\)',
    re.IGNORECASE | re.DOTALL)

_XHR_OPEN_RE = re.compile(
    r'''\.open\s*\(\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]\s*,\s*["'`]([^"'`]+)["'`]''',
    re.IGNORECASE)

# Generic "<verb>(<url string>, ...)" where verb implies a method but isn't
# necessarily on axios/http/api/client (e.g. bare `post('/x', body)`).
_GENERIC_VERB_CALL_RE = re.compile(
    r'\b(get|post|put|patch|delete)\s*\(\s*["\'`]([^"\'`]+)["\'`]',
    re.IGNORECASE)

_ROUTE_TABLE_RE = re.compile(
    r'''(?:path|route|url)\s*:\s*["'`](/[^"'`]*)["'`]''',
    re.IGNORECASE)

_NOISE_EXTENSIONS = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff",
                      ".woff2", ".ttf", ".eot", ".ico", ".map")


def _looks_like_route(path):
    if not path or not path.startswith("/"):
        return False
    low = path.lower()
    if any(low.endswith(ext) for ext in _NOISE_EXTENSIONS):
        return False
    if path in ("/", "//"):
        return False
    if re.search(r'\s', path):
        return False
    return True


def _resolve(path_or_url, base):
    if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
        return path_or_url
    if base:
        try:
            return urljoin(base, path_or_url)
        except Exception:
            return path_or_url
    return path_or_url


def _path_of(url_or_path):
    if url_or_path.startswith("http://") or url_or_path.startswith("https://"):
        parsed = urlparse(url_or_path)
        return parsed.path or "/"
    return url_or_path


def _norm_path(path):
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)
    return path


def _make_node(method, resolved, base, spec_label):
    method = (method or "ANY").upper()
    path = _norm_path(_path_of(resolved))
    node_id = "endpoint:{} {}".format(method, path)
    return {
        "id": node_id,
        "type": "endpoint",
        "label": "{} {}".format(method, path),
        "scope": "unknown",
        "props": {
            "method": method,
            "path": path,
            "source": "js-bundle",
            "service": spec_label,
            "spec": spec_label,
            "resolved_url": resolved if resolved != path else None,
        },
        "source_tool": "js-mine",
    }


def mine_js(text, base=None):
    """Regex-mine API endpoints out of a JS/HTML blob.

    Returns {"nodes": [...], "edges": []}. Method defaults to "ANY" unless the
    call site indicates one (axios.post(...), fetch(url, {method:'POST'}),
    xhr.open('PUT', ...), a route-table `method:` field, etc).
    """
    label = "<inline-js>"
    found = {}  # (method, path) -> node, so a detected method wins over ANY

    def record(method, raw_path_or_url):
        resolved = _resolve(raw_path_or_url, base)
        path = _path_of(resolved)
        if not _looks_like_route(path):
            return
        path = _norm_path(path)
        method = (method or "ANY").upper()
        key_any = ("ANY", path)
        key_method = (method, path)

        if method != "ANY":
            # A known method always wins; drop any prior ANY entry for this path.
            found.pop(key_any, None)
            found[key_method] = _make_node(method, resolved, base, label)
        else:
            if key_method not in found and not any(
                    k[1] == path and k[0] != "ANY" for k in found):
                found[key_method] = _make_node(method, resolved, base, label)

    # 1) axios.post('/x'), api.get('/y'), client.delete('/z') etc.
    for m in _METHOD_CALL_RE.finditer(text):
        record(m.group(1), m.group(2))

    # 2) fetch('/x', {method: 'POST', ...})
    for m in _FETCH_CALL_RE.finditer(text):
        url = m.group(1)
        opts = m.group(2) or ""
        method_m = _METHOD_OPTION_RE.search(opts)
        record(method_m.group(1) if method_m else "ANY", url)

    # 3) xhr.open('PUT', '/x')
    for m in _XHR_OPEN_RE.finditer(text):
        record(m.group(1), m.group(2))

    # 4) bare verb('/x', ...) calls not caught above (e.g. destructured http clients).
    for m in _GENERIC_VERB_CALL_RE.finditer(text):
        verb, path = m.group(1), m.group(2)
        if _looks_like_route(path):
            record(verb, path)

    # 5) route tables: {path: '/x', method: 'POST'} — scan each line/object
    #    occurrence and look for a nearby method: field.
    for m in _ROUTE_TABLE_RE.finditer(text):
        path = m.group(1)
        window = text[m.end():m.end() + 120]
        method_m = _METHOD_OPTION_RE.search(window)
        record(method_m.group(1) if method_m else "ANY", path)

    # 6) Any remaining bare path-looking string literals (fetch(url) where url
    #    is a plain string elsewhere not matched, generic API-looking routes).
    for m in _PATH_LITERAL_RE.finditer(text):
        record("ANY", m.group(1))

    # 7) Absolute URLs referencing API-ish paths.
    for m in _ABSOLUTE_URL_RE.finditer(text):
        url = m.group(1)
        path = _path_of(url)
        if _looks_like_route(path):
            record("ANY", url)

    return {"nodes": list(found.values()), "edges": []}


def mine_file(path, base=None):
    """Mine a single JS/HTML file on disk."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    result = mine_js(text, base=base)
    for node in result["nodes"]:
        node["props"]["service"] = os.path.basename(str(path))
        node["props"]["spec"] = str(path)
    return result


_JS_LIKE_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm")


def mine_dir(dirpath, base=None):
    """Mine every JS/HTML-like file under dirpath."""
    merged = {}
    for root, _dirs, files in os.walk(dirpath):
        for name in files:
            if os.path.splitext(name)[1].lower() in _JS_LIKE_EXT:
                full = os.path.join(root, name)
                try:
                    result = mine_file(full, base=base)
                except Exception:
                    continue
                for node in result["nodes"]:
                    merged[node["id"]] = node
    return {"nodes": list(merged.values()), "edges": []}


def _main():
    ap = argparse.ArgumentParser(description="Mine API endpoints out of JS/HTML bundles.")
    ap.add_argument("--file", action="append", default=[], help="JS/HTML file to mine. Repeatable.")
    ap.add_argument("--dir", default=None, help="Directory to recursively mine.")
    ap.add_argument("--base", default=None, help="Base URL to resolve relative paths against.")
    ap.add_argument("--graph", default=None, help="Engagement graph JSON to merge into.")
    ap.add_argument("--write", action="store_true", help="Write the merged graph back to --graph.")
    args = ap.parse_args()

    if not args.file and not args.dir:
        print("No input given (use --file and/or --dir).")
        return

    graph = None
    if args.graph and os.path.exists(args.graph):
        graph = Graph.load(args.graph)
    elif args.graph:
        graph = Graph(target=os.path.basename(args.graph))

    total = 0
    merged_nodes = {}
    for f in args.file:
        try:
            result = mine_file(f, base=args.base)
        except Exception as exc:  # pragma: no cover
            print("  !! {}: failed to mine ({})".format(f, exc))
            continue
        print("{}: {} endpoint(s)".format(f, len(result["nodes"])))
        for n in result["nodes"]:
            merged_nodes[n["id"]] = n

    if args.dir:
        result = mine_dir(args.dir, base=args.base)
        print("{}: {} endpoint(s)".format(args.dir, len(result["nodes"])))
        for n in result["nodes"]:
            merged_nodes[n["id"]] = n

    total = len(merged_nodes)
    print("TOTAL: {} unique endpoint(s)".format(total))

    if graph is not None:
        graph.merge({"nodes": list(merged_nodes.values()), "edges": []})
        if args.write and args.graph:
            graph.save(args.graph)
            print("Merged into graph: {}".format(args.graph))


if __name__ == "__main__":
    _main()
