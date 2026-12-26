"""Endpoint coverage gate — the guarantee that EVERY endpoint gets touched.

After the pipeline runs, this checks each endpoint node against the step trace:
did at least one TEST action actually hit it? Endpoints that no tool touched
(because a tool was missing, or because nothing targeted them) are reported as
coverage GAPS and the run is marked INCOMPLETE — fail-closed. This is what stops
a microservice/gateway endpoint from silently going untested.
"""


def endpoint_coverage(graph, manifest):
    """Return a coverage report over all in-scope endpoint nodes.

    coverage per endpoint:
      - "covered": a TEST step ran against it (or, in dry-run, is planned)
      - "skipped-only": TEST steps existed but every one was skipped (tool missing)
      - "untested": no TEST step targeted it at all
    """
    try:
        nodes = graph.to_dict().get("nodes", [])
    except Exception:
        nodes = []
    endpoints = [n for n in nodes
                 if n.get("type") == "endpoint" and n.get("scope") != "out"]

    tested = {}  # endpoint id -> set of statuses seen in TEST steps
    for s in manifest:
        if s.get("phase") == "test" and s.get("node"):
            tested.setdefault(s["node"], set()).add(s.get("status"))

    rows = []
    for e in sorted(endpoints, key=lambda n: n.get("id", "")):
        eid = e.get("id")
        props = e.get("props") or {}
        statuses = tested.get(eid, set())
        if {"ran", "planned"} & statuses:
            cov = "covered"
        elif statuses:
            cov = "skipped-only"
        else:
            cov = "untested"
        rows.append({
            "id": eid,
            "method": props.get("method"),
            "path": props.get("path"),
            "service": props.get("service"),
            "source": props.get("source"),
            "coverage": cov,
        })

    gaps = [r for r in rows if r["coverage"] != "covered"]
    return {
        "total": len(rows),
        "covered": len(rows) - len(gaps),
        "gaps": gaps,
        "rows": rows,
        "complete": len(gaps) == 0,
    }


def render_md(report, target="target"):
    lines = ["# Endpoint coverage — {}".format(target), ""]
    lines.append("**{}/{} endpoints covered** — {}".format(
        report["covered"], report["total"],
        "COMPLETE ✓" if report["complete"] else "INCOMPLETE — gaps below"))
    lines.append("")
    if report["gaps"]:
        lines.append("## Gaps (untested / tool-missing) — must be closed")
        for g in report["gaps"]:
            lines.append("- [ ] `{}`  _{}_  (service: {}, via {}) — **{}**".format(
                g["id"], g.get("method") or "", g.get("service") or "?",
                g.get("source") or "?", g["coverage"]))
        lines.append("")
    lines.append("## All endpoints")
    for r in report["rows"]:
        mark = "x" if r["coverage"] == "covered" else " "
        lines.append("- [{}] `{}`  (service: {}, via {}) — {}".format(
            mark, r["id"], r.get("service") or "?", r.get("source") or "?", r["coverage"]))
    lines.append("")
    return "\n".join(lines)
