"""Source Route Extractor.

Statically walks a source tree and extracts EVERY declared HTTP route/endpoint
across common web frameworks (Express/Koa/NestJS, FastAPI/Flask, Django,
Spring, Go gin/echo/chi/net-http, Rails, ASP.NET, Laravel, ...) using tolerant
regex/text scanning -- no real language parsers, no third-party deps.

Dynamic crawlers never see routes that are declared in source but never hit
during a crawl (feature-flagged, internal, rarely-used, etc). This module
exists to close that gap: over-discovery here is strongly preferred over
missing an endpoint.

Standard library only (os, re, json, pathlib, argparse).

Node contract (MUST match exactly -- the graph + pipeline depend on it):

    {
        "id": "endpoint:<METHOD> <path>",
        "type": "endpoint",
        "label": "<METHOD> <path>",
        "scope": "unknown",
        "props": {
            "method": "<GET|POST|...|ANY>",
            "path": "<route path>",
            "source": "source-route",
            "service": "<relpath or service dir>",
            "framework": "<express|fastapi|flask|django|spring|gin|chi|echo|nethttp|rails|nestjs|aspnet|laravel|...>",
            "file": "<relpath>",
            "line": <int>,
        },
        "source_tool": "route-extract",
    }
"""

import argparse
import os
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Walk configuration
# ---------------------------------------------------------------------------

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", "__pycache__",
    ".venv", "venv", "target", "bin", "obj", ".next", ".idea", ".vscode",
    "coverage", ".tox", "egg-info",
}

# Extensions we bother scanning at all (text source files).
TEXT_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py",
    ".java",
    ".go",
    ".rb",
    ".cs",
    ".php",
}

HTTP_METHODS = {
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL", "ANY",
}

# Standard REST-7 actions Rails `resources :things` expands to.
RAILS_RESOURCE_ACTIONS = [
    ("GET", ""),
    ("GET", "/new"),
    ("POST", ""),
    ("GET", "/{id}"),
    ("GET", "/{id}/edit"),
    ("PUT", "/{id}"),
    ("DELETE", "/{id}"),
]


def _is_binary(data):
    """Crude binary-file sniff: NUL byte present in the first chunk."""
    return b"\x00" in data


def iter_source_files(root):
    """Yield (abs_path, rel_path) for every candidate text source file under
    ``root``, skipping noisy / vendored / build directories and binaries."""
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git")]
        for fname in filenames:
            ext = Path(fname).suffix.lower()
            if ext not in TEXT_EXTENSIONS:
                continue
            abs_path = Path(dirpath) / fname
            try:
                with open(abs_path, "rb") as fh:
                    chunk = fh.read(4096)
            except OSError:
                continue
            if _is_binary(chunk):
                continue
            try:
                rel_path = abs_path.relative_to(root)
            except ValueError:
                rel_path = abs_path
            yield abs_path, rel_path


def service_for(rel_path):
    """Attribute a file to its top-level subdirectory under root (the
    microservice folder). Files directly at the root use '.'"""
    parts = Path(rel_path).parts
    if len(parts) <= 1:
        return "."
    return parts[0]


def normalize_path(path):
    """Ensure the path starts with '/' and strip surrounding whitespace/quotes."""
    path = path.strip()
    if not path:
        path = "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def join_paths(base, path):
    """Combine a controller/class base path with a method-level path."""
    base = (base or "").strip()
    path = (path or "").strip()
    if not base:
        return normalize_path(path)
    base = base.rstrip("/")
    if not base.startswith("/"):
        base = "/" + base
    if not path or path == "/":
        return normalize_path(base)
    if not path.startswith("/"):
        path = "/" + path
    return normalize_path(base + path)


def make_node(method, path, service, framework, file, line):
    method = (method or "ANY").upper()
    if method not in HTTP_METHODS:
        method = "ANY"
    path = normalize_path(path)
    node_id = "endpoint:%s %s" % (method, path)
    return {
        "id": node_id,
        "type": "endpoint",
        "label": "%s %s" % (method, path),
        "scope": "unknown",
        "props": {
            "method": method,
            "path": path,
            "source": "source-route",
            "service": service,
            "framework": framework,
            "file": str(file),
            "line": line,
        },
        "source_tool": "route-extract",
    }


# ---------------------------------------------------------------------------
# Per-framework regex patterns
# ---------------------------------------------------------------------------

_QS = r"""['"\`]([^'"\`]*)['"\`]"""  # a quoted string, single/double/backtick

# Express / Koa / generic JS router: app.get('/x', ...), router.post("/x", ...)
EXPRESS_RE = re.compile(
    r"""\b(?:app|router|route|server)\s*\.\s*(get|post|put|patch|delete|head|options|all)\s*\(\s*""" + _QS,
    re.IGNORECASE,
)

# NestJS class-level controller: @Controller('base') or @Controller("base")
NEST_CONTROLLER_RE = re.compile(
    r"""@Controller\s*\(\s*(?:""" + _QS + r""")?\s*\)""",
)

# NestJS method decorator: @Get('x'), @Post(), @Put("x"), etc.
NEST_METHOD_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete|Head|Options|All)\s*\(\s*(?:""" + _QS + r""")?\s*\)""",
)

# FastAPI / Flask decorator style: @app.get("/x"), @router.post('/x')
FASTAPI_RE = re.compile(
    r"""@(?:\w+)\s*\.\s*(get|post|put|patch|delete|head|options|route)\s*\(\s*""" + _QS
    + r"""(?:\s*,\s*(.*))?\)""",
)

# Flask add_url_rule('/x', ..., methods=[...])
ADD_URL_RULE_RE = re.compile(
    r"""add_url_rule\s*\(\s*""" + _QS + r"""(?:\s*,\s*(.*))?\)""",
)

# methods=["POST", "PUT"] / methods=('POST',)
METHODS_KW_RE = re.compile(r"""methods\s*=\s*[\[\(]([^\]\)]*)[\]\)]""", re.IGNORECASE)

# Django path("x/", ...) / re_path(r"^x$", ...) / url(...)
DJANGO_RE = re.compile(
    r"""\b(?:path|re_path|url)\s*\(\s*r?""" + _QS,
)

# Spring class-level @RequestMapping("/base") or @RequestMapping(value="/base")
SPRING_CLASS_RE = re.compile(
    r"""@RequestMapping\s*\(\s*(?:value\s*=\s*)?""" + _QS,
)

# Spring method mapping shorthand: @GetMapping("/x"), @PostMapping(value="/x")
SPRING_METHOD_SHORT_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete)Mapping\s*\(\s*(?:value\s*=\s*)?""" + _QS + r"""\)""",
)
SPRING_METHOD_SHORT_NOPATH_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete)Mapping\s*\(\s*\)""",
)

# Spring @RequestMapping(value="/x", method=RequestMethod.POST)
SPRING_REQMAPPING_METHOD_RE = re.compile(
    r"""@RequestMapping\s*\(\s*(?:value\s*=\s*)?""" + _QS
    + r"""\s*,\s*method\s*=\s*RequestMethod\.(\w+)\s*\)""",
    re.IGNORECASE,
)

# Go gin/echo/chi: r.GET("/x", ...), e.POST(...), router.Get("/x", ...)
GO_ROUTER_RE = re.compile(
    r"""\b\w+\s*\.\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*""" + _QS,
)

# Go net/http: mux.HandleFunc("/x", ...) / http.HandleFunc("/x", ...) / http.Handle("/x", ...)
GO_NETHTTP_RE = re.compile(
    r"""\b\w+\s*\.\s*(?:HandleFunc|Handle)\s*\(\s*""" + _QS,
)

# Rails: get '/x', post "x", match '/x', => '/x'
RAILS_METHOD_RE = re.compile(
    r"""\b(get|post|put|patch|delete|match)\s+""" + _QS,
)
RAILS_RESOURCES_RE = re.compile(
    r"""\bresources?\s+:(\w+)""",
)

# ASP.NET attributes: [HttpGet("x")], [HttpPost], [Route("x")]
ASPNET_HTTPVERB_RE = re.compile(
    r"""\[Http(Get|Post|Put|Patch|Delete|Head|Options)(?:\s*\(\s*""" + _QS + r"""\s*\))?\]""",
)
ASPNET_ROUTE_RE = re.compile(
    r"""\[Route\s*\(\s*""" + _QS + r"""\s*\)\]""",
)

# Laravel: Route::get('/x', ...), Route::post("/x", ...), Route::match([...], '/x', ...)
LARAVEL_RE = re.compile(
    r"""Route\s*::\s*(get|post|put|patch|delete|options|any)\s*\(\s*""" + _QS,
    re.IGNORECASE,
)
LARAVEL_MATCH_RE = re.compile(
    r"""Route\s*::\s*match\s*\(\s*\[([^\]]*)\]\s*,\s*""" + _QS,
    re.IGNORECASE,
)


def _line_no(text, offset):
    return text.count("\n", 0, offset) + 1


def _methods_from_kw_blob(blob, default="GET"):
    """Parse a methods=[...] keyword blob into a list of HTTP methods."""
    if not blob:
        return [default]
    m = METHODS_KW_RE.search(blob)
    if not m:
        return [default]
    items = re.findall(r"""['"\`](\w+)['"\`]""", m.group(1))
    if not items:
        return [default]
    return [i.upper() for i in items]


# ---------------------------------------------------------------------------
# Extraction per file (framework-agnostic dispatch)
# ---------------------------------------------------------------------------

def _extract_js_ts(text, rel_path, service, nodes_out):
    file = rel_path

    # Express/Koa/generic router calls.
    for m in EXPRESS_RE.finditer(text):
        method = m.group(1).upper()
        path = m.group(2)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, path, service, "express", file, line))

    # NestJS: find controller base paths, and attach nearest-preceding
    # @Controller base to each @Get/@Post/... in the same file (best-effort,
    # single-controller-per-file heuristic that also tolerates multiple).
    controller_spans = []  # (start_offset, base_path)
    for m in NEST_CONTROLLER_RE.finditer(text):
        base = m.group(1) or ""
        controller_spans.append((m.start(), base))

    def _base_for_offset(offset):
        base = ""
        for start, b in controller_spans:
            if start <= offset:
                base = b
            else:
                break
        return base

    for m in NEST_METHOD_RE.finditer(text):
        method = m.group(1).upper()
        path = m.group(2) or ""
        base = _base_for_offset(m.start())
        full_path = join_paths(base, path)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, full_path, service, "nestjs", file, line))


def _extract_py(text, rel_path, service, nodes_out):
    file = rel_path

    # FastAPI / Flask decorator style: @app.get(...), @router.post(...),
    # @app.route("/x", methods=[...])
    for m in FASTAPI_RE.finditer(text):
        verb = m.group(1).lower()
        path = m.group(2)
        rest = m.group(3) or ""
        line = _line_no(text, m.start())
        if verb == "route":
            methods = _methods_from_kw_blob(rest, default="GET")
            for method in methods:
                nodes_out.append(make_node(method, path, service, "flask", file, line))
        else:
            framework = "fastapi"
            nodes_out.append(make_node(verb, path, service, framework, file, line))

    # Flask add_url_rule
    for m in ADD_URL_RULE_RE.finditer(text):
        path = m.group(1)
        rest = m.group(2) or ""
        line = _line_no(text, m.start())
        methods = _methods_from_kw_blob(rest, default="GET")
        for method in methods:
            nodes_out.append(make_node(method, path, service, "flask", file, line))

    # Django path()/re_path()/url() -- only really meaningful in urls.py-ish
    # files, but tolerant extraction scans everywhere; over-discovery is fine.
    if "urls" in str(file).lower() or DJANGO_RE.search(text):
        for m in DJANGO_RE.finditer(text):
            path = m.group(1)
            line = _line_no(text, m.start())
            nodes_out.append(make_node("ANY", path, service, "django", file, line))


def _extract_java(text, rel_path, service, nodes_out):
    file = rel_path

    # Class-level @RequestMapping base path (first one in the file, best-effort).
    class_base = ""
    cm = SPRING_CLASS_RE.search(text)
    if cm:
        class_base = cm.group(1) or ""

    for m in SPRING_METHOD_SHORT_RE.finditer(text):
        method = m.group(1).upper()
        path = m.group(2)
        full_path = join_paths(class_base, path)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, full_path, service, "spring", file, line))

    for m in SPRING_METHOD_SHORT_NOPATH_RE.finditer(text):
        method = m.group(1).upper()
        full_path = join_paths(class_base, "")
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, full_path, service, "spring", file, line))

    for m in SPRING_REQMAPPING_METHOD_RE.finditer(text):
        path = m.group(1)
        method = m.group(2).upper()
        full_path = join_paths(class_base, path)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, full_path, service, "spring", file, line))

    # Plain @RequestMapping("/x") with no explicit method == ANY, but skip the
    # class-level declaration itself (handled as class_base above). We detect
    # method-level usage by requiring it not be immediately followed by a class
    # keyword on the same/next line; tolerant best-effort, so just emit all and
    # let dedupe handle overlaps with the short-form mappings.
    for m in SPRING_CLASS_RE.finditer(text):
        path = m.group(1) or ""
        # Heuristic: treat as a method mapping only if a method short-form
        # mapping doesn't already cover this exact offset context -- still
        # emit as ANY since RequestMapping without method applies to all verbs.
        line = _line_no(text, m.start())
        nodes_out.append(make_node("ANY", join_paths("", path), service, "spring", file, line))


def _extract_go(text, rel_path, service, nodes_out):
    file = rel_path

    for m in GO_ROUTER_RE.finditer(text):
        method = m.group(1).upper()
        path = m.group(2)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, path, service, "gin", file, line))

    for m in GO_NETHTTP_RE.finditer(text):
        path = m.group(1)
        line = _line_no(text, m.start())
        nodes_out.append(make_node("ANY", path, service, "nethttp", file, line))


def _extract_ruby(text, rel_path, service, nodes_out):
    file = rel_path

    for m in RAILS_METHOD_RE.finditer(text):
        method = m.group(1).upper()
        if method == "MATCH":
            method = "ANY"
        path = m.group(2)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, path, service, "rails", file, line))

    for m in RAILS_RESOURCES_RE.finditer(text):
        resource = m.group(1)
        line = _line_no(text, m.start())
        for method, suffix in RAILS_RESOURCE_ACTIONS:
            path = "/" + resource + suffix
            nodes_out.append(make_node(method, path, service, "rails", file, line))


def _extract_csharp(text, rel_path, service, nodes_out):
    file = rel_path

    # Collect [Route("x")] occurrences to use as a loose class/method base.
    route_base = ""
    rm = ASPNET_ROUTE_RE.search(text)
    if rm:
        route_base = rm.group(1) or ""

    for m in ASPNET_HTTPVERB_RE.finditer(text):
        method = m.group(1).upper()
        path = m.group(2) or ""
        full_path = join_paths(route_base, path)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, full_path, service, "aspnet", file, line))


def _extract_php(text, rel_path, service, nodes_out):
    file = rel_path

    for m in LARAVEL_RE.finditer(text):
        method = m.group(1).upper()
        if method == "ANY":
            method = "ANY"
        path = m.group(2)
        line = _line_no(text, m.start())
        nodes_out.append(make_node(method, path, service, "laravel", file, line))

    for m in LARAVEL_MATCH_RE.finditer(text):
        methods_blob = m.group(1)
        path = m.group(2)
        line = _line_no(text, m.start())
        methods = re.findall(r"""['"\`](\w+)['"\`]""", methods_blob)
        if not methods:
            methods = ["ANY"]
        for method in methods:
            nodes_out.append(make_node(method.upper(), path, service, "laravel", file, line))


_EXT_DISPATCH = {
    ".js": _extract_js_ts, ".jsx": _extract_js_ts, ".ts": _extract_js_ts,
    ".tsx": _extract_js_ts, ".mjs": _extract_js_ts, ".cjs": _extract_js_ts,
    ".py": _extract_py,
    ".java": _extract_java,
    ".go": _extract_go,
    ".rb": _extract_ruby,
    ".cs": _extract_csharp,
    ".php": _extract_php,
}


def extract_routes(root):
    """Walk ``root`` and statically extract every declared HTTP route.

    Returns a dict: {"nodes": [...], "edges": []} suitable for
    ``core.graph.Graph().merge(result)``.
    """
    root = Path(root)
    raw_nodes = []

    for abs_path, rel_path in iter_source_files(root):
        ext = Path(abs_path).suffix.lower()
        handler = _EXT_DISPATCH.get(ext)
        if handler is None:
            continue
        try:
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue

        service = service_for(rel_path)
        handler(text, rel_path, service, raw_nodes)

    # De-duplicate by id. First observation wins for service/file/line
    # attribution (keeps the result deterministic for a given walk order).
    deduped = {}
    for node in raw_nodes:
        node_id = node["id"]
        if node_id not in deduped:
            deduped[node_id] = node

    return {"nodes": list(deduped.values()), "edges": []}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _summarize(result):
    by_service = {}
    for node in result["nodes"]:
        svc = node["props"].get("service", "?")
        by_service.setdefault(svc, 0)
        by_service[svc] += 1
    return by_service


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Statically extract declared HTTP routes/endpoints from a source tree.",
    )
    parser.add_argument("--src", required=True, help="Path to the source tree root to scan.")
    parser.add_argument("--graph", help="Path to a graph JSON file to load/merge/save.")
    parser.add_argument(
        "--write", action="store_true",
        help="Merge discovered endpoints into --graph and save it back.",
    )
    args = parser.parse_args(argv)

    result = extract_routes(args.src)

    by_service = _summarize(result)
    total = len(result["nodes"])
    print("source-route-extract: %d endpoint(s) discovered across %d service(s)" % (
        total, len(by_service)))
    for svc in sorted(by_service):
        print("  %-30s %d" % (svc, by_service[svc]))

    if args.graph:
        # Make `core` importable when running this file directly from
        # within the endpoints/ package dir.
        platform_dir = Path(__file__).resolve().parent.parent
        if str(platform_dir) not in sys.path:
            sys.path.insert(0, str(platform_dir))
        from core.graph import Graph  # noqa: E402

        if os.path.exists(args.graph):
            graph = Graph.load(args.graph)
        else:
            graph = Graph(target=args.src)

        graph.merge(result)

        if args.write:
            graph.save(args.graph)
            print("Wrote %d total node(s) to %s" % (len(graph.nodes), args.graph))
        else:
            print("(dry run: pass --write to persist merged graph to %s)" % args.graph)

    return 0


if __name__ == "__main__":
    # Ensure `platform/` is on sys.path so `python3 -m endpoints.route_extract`
    # (or direct execution) can resolve `core.graph` imports.
    platform_dir = Path(__file__).resolve().parent.parent
    if str(platform_dir) not in sys.path:
        sys.path.insert(0, str(platform_dir))
    sys.exit(main())
