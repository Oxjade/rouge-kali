"""Python source analysis for the CODE-GRAPH layer, using the stdlib ``ast`` module.

Pipeline
--------
1. Walk ``*.py`` under a root, parse each with ``ast``.
2. Emit a ``source_function`` node per function/method.
3. Build the CALL GRAPH: edges source_function -> source_function rel ``calls``.
4. Detect SINKS (schema_ext.SINKS): a dangerous call site becomes a ``sink`` node
   plus an edge source_function -> sink rel ``reaches``.
5. TAINT heuristic: if a sink's argument derives from the enclosing function's
   PARAMETERS, and that function is an entry (or is reachable from an entry via
   ``calls`` edges), ALSO emit an ``unconfirmed`` ``finding`` node with an edge
   finding -> sink rel ``affects``. This is the "untrusted input reaches RCE sink"
   signal; the rce/verify.py oracle confirms it later.

Every emitted node sets ``source_tool`` to ``"codegraph"``.

Standard library only (ast, os).
"""

import ast
import os

from . import schema_ext

SOURCE_TOOL = "codegraph"

# Decorator dotted-name suffixes that mark a function as a request handler
# (and therefore an entry point where arguments are attacker-controlled).
_ROUTE_DECORATOR_SUFFIXES = ("route", "get", "post", "put", "delete", "patch")


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------
def _dotted_name(node):
    """Return the dotted name of a call target / decorator, or None.

    Examples: ast for ``os.system``   -> "os.system"
              ast for ``system``      -> "system"
              ast for ``self.run``    -> "self.run"
              ast for ``a.b.c()``     -> "a.b.c"
    """
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    elif isinstance(cur, ast.Call):
        # e.g. foo().bar -> stop; not resolvable to a simple dotted name.
        return None
    else:
        # Subscript / literal / etc. — not a plain dotted name.
        if not parts:
            return None
    parts.reverse()
    return ".".join(parts)


def _base_name(call_func):
    """Return the simple (last) name of a call target, for call-graph matching."""
    if isinstance(call_func, ast.Name):
        return call_func.id
    if isinstance(call_func, ast.Attribute):
        return call_func.attr
    return None


def _func_arg_names(func_node):
    """Return the list of parameter names of a FunctionDef/AsyncFunctionDef."""
    a = func_node.args
    names = []
    for group in (getattr(a, "posonlyargs", []), a.args, a.kwonlyargs):
        names.extend(arg.arg for arg in group)
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return names


def _is_route_decorated(func_node):
    """True if any decorator looks like a web route (@app.route/@router.get/...)."""
    for dec in func_node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        name = _dotted_name(target)
        if not name:
            continue
        last = name.rsplit(".", 1)[-1]
        if last in _ROUTE_DECORATOR_SUFFIXES:
            return True
    return False


def _is_entry(func_node, is_toplevel):
    """Heuristic: is this function an entry point (attacker-reachable surface)?

    True when the function is module-level, decorated as a web route, or named
    like a handler (handle*/main/view*).
    """
    name = func_node.name
    if is_toplevel:
        return True
    if _is_route_decorated(func_node):
        return True
    if name == "main" or name.startswith("handle") or name.startswith("view"):
        return True
    return False


def _tainted_names(func_node):
    """Names within ``func_node`` that derive from its parameters.

    Starts from the parameter names and grows the set across simple assignments
    ``x = <expr involving a tainted name>`` with a couple of fixed-point passes.
    Conservative: only direct name flow, no attribute/field tracking.
    """
    tainted = set(_func_arg_names(func_node))

    assigns = []  # (target_names, names_used_in_value)
    for child in _walk_within_function(func_node):
        if isinstance(child, ast.Assign):
            tgt_names = [t.id for t in child.targets if isinstance(t, ast.Name)]
            used = {n.id for n in ast.walk(child.value) if isinstance(n, ast.Name)}
            assigns.append((tgt_names, used))
        elif isinstance(child, (ast.AnnAssign, ast.AugAssign)):
            if isinstance(child.target, ast.Name) and child.value is not None:
                used = {n.id for n in ast.walk(child.value) if isinstance(n, ast.Name)}
                assigns.append(([child.target.id], used))

    # Fixed point (bounded) so chains x=param; y=x; z=y propagate.
    for _ in range(len(assigns) + 1):
        changed = False
        for tgt_names, used in assigns:
            if used & tainted:
                for t in tgt_names:
                    if t not in tainted:
                        tainted.add(t)
                        changed = True
        if not changed:
            break
    return tainted


def _call_arg_is_tainted(call_node, tainted):
    """True if any positional/keyword argument references a tainted name."""
    arg_subtrees = list(call_node.args) + [kw.value for kw in call_node.keywords]
    for sub in arg_subtrees:
        for n in ast.walk(sub):
            if isinstance(n, ast.Name) and n.id in tainted:
                return True
    return False


def _has_shell_true(call_node):
    """True if the call passes shell=True (keyword constant True)."""
    for kw in call_node.keywords:
        if kw.arg == "shell":
            v = kw.value
            if isinstance(v, ast.Constant) and v.value is True:
                return True
    return False


def _walk_within_function(func_node):
    """Yield nodes belonging to ``func_node`` but NOT inside a nested def.

    This attributes calls/assignments to their *nearest* enclosing function, so a
    nested helper's body is analysed under its own source_function node instead.
    """
    def _iter(node):
        # Do not cross into a nested function/class — it is analysed separately.
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        yield node
        for child in ast.iter_child_nodes(node):
            yield from _iter(child)

    for stmt in func_node.body:
        yield from _iter(stmt)


def _match_sink(dotted, call_node, lang="python"):
    """Return the matching sink descriptor for ``dotted`` call target, or None."""
    if dotted is None:
        return None
    for sink in schema_ext.SINKS.get(lang, []):
        pat = sink["pattern"]
        if pat.endswith(".*"):
            prefix = pat[:-2]
            # match subprocess.call / subprocess.run / subprocess.Popen / ...
            if dotted == prefix or dotted.startswith(prefix + "."):
                if sink.get("requires_shell_true") and not _has_shell_true(call_node):
                    continue
                return sink
        else:
            # match exact dotted, or a bare last-segment call (e.g. "system" after
            # `from os import system`) only for single-segment patterns.
            if dotted == pat:
                if sink.get("requires_shell_true") and not _has_shell_true(call_node):
                    continue
                return sink
            if "." not in pat and dotted.rsplit(".", 1)[-1] == pat and "." not in dotted:
                if sink.get("requires_shell_true") and not _has_shell_true(call_node):
                    continue
                return sink
    return None


def _snippet(src, node):
    """Best-effort source snippet for a node, collapsed to one line."""
    seg = None
    try:
        seg = ast.get_source_segment(src, node)
    except Exception:
        seg = None
    if seg is None:
        try:
            seg = ast.unparse(node)
        except Exception:
            seg = "<call>"
    return " ".join(seg.split())[:160]


# ---------------------------------------------------------------------------
# Function collection
# ---------------------------------------------------------------------------
class _FuncInfo(object):
    __slots__ = ("id", "name", "relpath", "line", "args", "is_entry", "node")

    def __init__(self, fid, name, relpath, line, args, is_entry, node):
        self.id = fid
        self.name = name
        self.relpath = relpath
        self.line = line
        self.args = args
        self.is_entry = is_entry
        self.node = node


def _collect_functions(tree, relpath):
    """Walk a module tree; return a list of _FuncInfo for every function/method."""
    out = []

    def _visit(node, is_toplevel):
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fid = "source_function:{}:{}:{}".format(relpath, child.name, child.lineno)
                out.append(_FuncInfo(
                    fid=fid,
                    name=child.name,
                    relpath=relpath,
                    line=child.lineno,
                    args=_func_arg_names(child),
                    is_entry=_is_entry(child, is_toplevel),
                    node=child,
                ))
                # Descend into the function body (nested funcs are not top-level).
                _visit(child, is_toplevel=False)
            elif isinstance(child, ast.ClassDef):
                # Methods are not module-level entries unless route-decorated/named.
                _visit(child, is_toplevel=False)

    _visit(tree, is_toplevel=True)
    return out


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def _iter_py_files(root):
    if os.path.isfile(root):
        if root.endswith(".py"):
            yield root, os.path.basename(root)
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip common noise dirs.
        dirnames[:] = [d for d in dirnames
                       if d not in (".git", "__pycache__", "node_modules", ".venv", "venv")]
        for fn in filenames:
            if fn.endswith(".py"):
                full = os.path.join(dirpath, fn)
                yield full, os.path.relpath(full, root)


def analyze_path(root):
    """Analyse Python source under ``root``; return {"nodes": [...], "edges": [...]}.

    Nodes/edges conform to CONTRACT.md Section 1 and set source_tool "codegraph".
    """
    nodes = []
    edges = []

    all_funcs = []                 # list[_FuncInfo]
    name_to_ids = {}               # funcname -> set(function ids)  (call-graph)
    sources = {}                   # relpath -> source text

    # ---- Pass A: collect every function, emit source_function nodes ----
    for full, relpath in _iter_py_files(root):
        try:
            with open(full, "r", encoding="utf-8") as fh:
                src = fh.read()
            tree = ast.parse(src, filename=full)
        except (SyntaxError, UnicodeDecodeError, OSError):
            continue  # best-effort: skip unparseable files
        sources[relpath] = src
        funcs = _collect_functions(tree, relpath)
        for fi in funcs:
            all_funcs.append(fi)
            name_to_ids.setdefault(fi.name, set()).add(fi.id)
            nodes.append({
                "id": fi.id,
                "type": "source_function",
                "label": fi.name,
                "scope": "unknown",
                "props": {
                    "file": fi.relpath,
                    "line": fi.line,
                    "args": fi.args,
                    "is_entry": fi.is_entry,
                },
                "source_tool": SOURCE_TOOL,
            })

    # ---- Pass B: per function, build call edges + detect sinks (defer findings) ----
    calls_adj = {}                 # caller_id -> set(callee_id)   (for reachability)
    sink_records = []              # dicts describing each detected sink
    seen_sink_ids = set()

    for fi in all_funcs:
        src = sources.get(fi.relpath, "")
        tainted = _tainted_names(fi.node)

        for child in _walk_within_function(fi.node):
            if not isinstance(child, ast.Call):
                continue
            call = child

            # --- call graph: edge to any locally-defined function of that name ---
            base = _base_name(call.func)
            if base and base in name_to_ids:
                for callee_id in name_to_ids[base]:
                    if callee_id == fi.id:
                        continue  # ignore trivial self-recursion edge noise
                    edges.append({"source": fi.id, "target": callee_id, "rel": "calls"})
                    calls_adj.setdefault(fi.id, set()).add(callee_id)

            # --- sink detection ---
            dotted = _dotted_name(call.func)
            sink = _match_sink(dotted, call, "python")
            if sink is None:
                continue

            line = getattr(call, "lineno", fi.line)
            sink_id = "sink:{}:{}".format(fi.relpath, line)
            snippet = _snippet(src, call)
            if sink_id not in seen_sink_ids:
                seen_sink_ids.add(sink_id)
                nodes.append({
                    "id": sink_id,
                    "type": "sink",
                    "label": sink["label"],
                    "scope": "unknown",
                    "props": {
                        "cwe": sink["cwe"],
                        "vuln_class": sink["vuln_class"],
                        "snippet": snippet,
                        "label": sink["label"],
                        "file": fi.relpath,
                        "line": line,
                    },
                    "source_tool": SOURCE_TOOL,
                })
            # function reaches the sink
            edges.append({"source": fi.id, "target": sink_id, "rel": "reaches"})

            sink_records.append({
                "func": fi,
                "sink_id": sink_id,
                "line": line,
                "snippet": snippet,
                "sink": sink,
                "tainted": _call_arg_is_tainted(call, tainted),
            })

    # ---- reachability from entry functions over "calls" edges ----
    reachable = set(fi.id for fi in all_funcs if fi.is_entry)
    frontier = list(reachable)
    while frontier:
        cur = frontier.pop()
        for callee in calls_adj.get(cur, ()):
            if callee not in reachable:
                reachable.add(callee)
                frontier.append(callee)

    # ---- Pass C: emit findings for tainted sinks reachable from an entry ----
    seen_finding_ids = set()
    for rec in sink_records:
        fi = rec["func"]
        if not rec["tainted"]:
            continue
        if fi.id not in reachable:
            continue
        finding_id = "finding:codegraph:{}:{}".format(fi.relpath, rec["line"])
        if finding_id in seen_finding_ids:
            continue
        seen_finding_ids.add(finding_id)
        sink = rec["sink"]
        nodes.append({
            "id": finding_id,
            "type": "finding",
            "label": "untrusted input reaches {}".format(sink["label"]),
            "scope": "unknown",
            "props": {
                "severity": "high",
                "status": "unconfirmed",
                "cwe": sink["cwe"],
                "vuln_class": sink["vuln_class"],
                "evidence": rec["snippet"],
                "file": fi.relpath,
                "line": rec["line"],
            },
            "source_tool": SOURCE_TOOL,
        })
        edges.append({"source": finding_id, "target": rec["sink_id"], "rel": "affects"})

    return {"nodes": nodes, "edges": edges}
