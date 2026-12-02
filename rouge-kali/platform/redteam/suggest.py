"""Surface the relevant claude-red red-team playbook(s) per whiteboard node.

Mirrors orchestrator.print_suggestions, but for methodology skills instead of
tools. Read-only; executes nothing.

    python3 -m redteam.suggest [--graph path]
"""
import argparse
import os
import sys
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parents[1]
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402
from redteam.skills_index import load_index, skills_for_node, REDTEAM_DIR  # noqa: E402

DEFAULT_GRAPH = PLATFORM_ROOT / "examples" / "sample-graph.json"


def _rel(abs_path):
    try:
        return os.path.relpath(abs_path, REDTEAM_DIR.parents[1])  # relative to the skill dir
    except (ValueError, TypeError):
        return abs_path


def suggest_skills(graph, index=None, per_node=4):
    index = index if index is not None else load_index()
    out = []
    for node in graph.in_scope():
        picks = skills_for_node(node, index=index, limit=per_node)
        if not picks:
            continue
        out.append({
            "node_id": node.get("id"),
            "node_type": node.get("type"),
            "skills": [{
                "name": s.get("name"),
                "category": s.get("category"),
                "description": (s.get("description") or "")[:140],
                "path": s.get("path"),
            } for s in picks],
        })
    return out


def print_skill_suggestions(graph, index=None, per_node=4):
    index = index if index is not None else load_index()
    print("=" * 72)
    print(" RED-TEAM PLAYBOOK SUGGESTIONS  (claude-red, read-only — nothing executed)")
    print("=" * 72)
    rows = suggest_skills(graph, index=index, per_node=per_node)
    if not rows:
        print("\n (no in-scope nodes matched a red-team skill)")
    for r in rows:
        print("")
        print(" {}  [{}]".format(r["node_id"], r["node_type"]))
        for s in r["skills"]:
            print("   - {:<28} {:<18} {}".format(
                s["name"], s["category"], s["description"]))
    print("")
    print("-" * 72)
    print(" Full playbooks: rouge-kali/references/redteam/skills/<category>/<name>/SKILL.md")
    print("-" * 72)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Suggest red-team playbooks per whiteboard node.")
    ap.add_argument("--graph", default=str(DEFAULT_GRAPH), help="engagement graph JSON")
    ap.add_argument("--per-node", type=int, default=4, help="max skills per node")
    args = ap.parse_args(argv)
    graph = Graph.load(args.graph)
    print_skill_suggestions(graph, per_node=args.per_node)


if __name__ == "__main__":
    main()
