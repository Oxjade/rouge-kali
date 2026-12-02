"""Load and query the vendored claude-red red-team skill catalog.

The catalog lives at references/redteam/index.json (79 skills across 23
categories). This module maps a rouge-kali whiteboard node (or finding) to the
relevant red-team playbook(s) so the orchestrator/agent can load deep
methodology on demand -- the same graph-driven pattern as suggest_tools().

Read-only. Loads JSON + resolves paths; never executes anything.
"""
import os
import sys
from pathlib import Path

# platform/redteam/skills_index.py -> parents[2] == the rouge-kali skill dir.
_THIS = Path(__file__).resolve()
PLATFORM_ROOT = _THIS.parents[1]
REDTEAM_DIR = _THIS.parents[2] / "references" / "redteam"
DEFAULT_INDEX = REDTEAM_DIR / "index.json"

# Make `orchestrator` importable so we can reuse its node->category logic.
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

try:  # reuse the SAME category heuristics the tool planner uses
    from orchestrator.orchestrate import _node_categories, _is_http_service  # noqa: E402
except Exception:  # pragma: no cover - keep the bridge usable in isolation
    def _is_http_service(node):
        label = (node.get("label") or "").lower()
        props = node.get("props") or {}
        blob = " ".join(str(v).lower() for v in props.values())
        text = label + " " + blob
        return "http" in text or props.get("port") in (80, 443, 8080, 8443)

    def _node_categories(node):
        ntype = node.get("type")
        if ntype == "service" and _is_http_service(node):
            return ["web", "vuln", "recon"]
        return {"domain": ["recon"], "host": ["recon"], "endpoint": ["web", "vuln"],
                "credential": ["password"], "finding": ["exploit", "vuln"]}.get(ntype, ["recon"])


# rouge-kali tool/phase category -> claude-red categories (ordered by relevance).
ROUGE_TO_REDTEAM = {
    "web": ["web", "api", "auth"],
    "recon": ["recon", "network"],
    "vuln": ["web", "network", "exploit-dev", "fuzzing"],
    "password": ["active-directory", "auth", "post-exploitation"],
    "exploit": ["exploit-dev", "infrastructure", "web"],
    "post": ["post-exploitation", "privesc", "active-directory"],
    "wireless": ["wireless", "network"],
    "forensics": ["forensics"],
    "reverse-engineering": ["exploit-dev", "crypto"],
    "cloud": ["cloud", "container", "cicd"],
}

# finding vuln_class / cwe hint -> substrings to match against skill names (rank first).
VULN_CLASS_TO_SKILL = {
    "sqli": ["sqli"], "cwe-89": ["sqli"],
    "xss": ["xss"], "cwe-79": ["xss"],
    "ssrf": ["ssrf"], "cwe-918": ["ssrf"],
    "deserialization": ["deserialization"], "cwe-502": ["deserialization"],
    "command-injection": ["command", "initial-access", "injection"], "cwe-78": ["command", "initial-access", "injection"],
    "code-injection": ["injection", "exploit"], "cwe-94": ["injection", "exploit"],
    "xxe": ["xxe", "xml"], "cwe-611": ["xxe", "xml"],
    "ssti": ["ssti", "template"],
}


def load_index(path=None):
    """Return the catalog's skill list, each dict given an absolute `abs_path`.
    Missing/invalid file -> []."""
    import json
    path = path or DEFAULT_INDEX
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, OSError, ValueError):
        return []
    skills = data.get("skills", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    out = []
    for s in skills:
        if not isinstance(s, dict) or "name" not in s:
            continue
        s = dict(s)
        rel = s.get("path", "")
        s["abs_path"] = str((REDTEAM_DIR / rel)) if rel else None
        out.append(s)
    return out


def _dedupe_keep_order(seq):
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def redteam_categories_for_node(node):
    """Map a node's rouge-kali categories onto claude-red categories, ordered."""
    cats = _node_categories(node) or []
    mapped = []
    for c in cats:
        mapped.extend(ROUGE_TO_REDTEAM.get(c, []))
    # endpoints / web findings also imply web directly
    if node.get("type") == "endpoint":
        mapped = ["web", "api"] + mapped
    return _dedupe_keep_order(mapped)


def skills_for_categories(cats, index=None, limit=8):
    """Skills whose category is in `cats`, ranked by the order of `cats`."""
    index = index if index is not None else load_index()
    rank = {c: i for i, c in enumerate(cats)}
    picks = [s for s in index if s.get("category") in rank]
    picks.sort(key=lambda s: (rank[s["category"]], s["name"]))
    return picks[:limit]


def _vuln_class_matches(node, index):
    props = node.get("props") or {}
    hints = []
    for key in ("vuln_class", "cwe"):
        val = str(props.get(key, "")).lower()
        if val in VULN_CLASS_TO_SKILL:
            hints.extend(VULN_CLASS_TO_SKILL[val])
    if not hints:
        return []
    hits = []
    for s in index:
        nm = s.get("name", "").lower()
        if any(h in nm for h in hints):
            hits.append(s)
    return hits


def skills_for_node(node, index=None, limit=6):
    """Return up to `limit` red-team skills relevant to this node.
    For findings, vuln-class/CWE-matched skills rank first."""
    index = index if index is not None else load_index()
    ordered = []
    if node.get("type") == "finding":
        ordered.extend(_vuln_class_matches(node, index))
    cats = redteam_categories_for_node(node)
    ordered.extend(skills_for_categories(cats, index=index, limit=limit * 2))
    # dedupe by skill name, keep order
    seen = set()
    out = []
    for s in ordered:
        if s["name"] in seen:
            continue
        seen.add(s["name"])
        out.append(s)
        if len(out) >= limit:
            break
    return out
