"""Parser for nikto JSON output (-Format json -output).

nikto writes a JSON array; each record describes one host and carries a
``vulnerabilities`` list. Emits one finding node per vulnerability with an
``affects`` edge to the affected endpoint/host, conforming to CONTRACT.md
Section 1. Anything not parseable as JSON yields an empty result.
"""
import json

SOURCE_TOOL = "nikto"


def _target_id(host, url):
    """Prefer a full endpoint id when the vulnerability carries a URL."""
    if url:
        u = str(url)
        if u.startswith("http://") or u.startswith("https://"):
            return "endpoint:%s" % u
        if u.startswith("/") and host:
            base = str(host).rstrip("/")
            return "endpoint:%s%s" % (base, u)
    return "host:%s" % host if host else None


def parse(path):
    """Parse a nikto JSON file into {"nodes": [...], "edges": [...]}."""
    nodes = []
    edges = []
    seen = set()

    try:
        with open(path, "r") as fh:
            data = json.load(fh)
    except (FileNotFoundError, OSError, ValueError):
        return {"nodes": nodes, "edges": edges}

    # Modern nikto emits a list; tolerate a single object or {hosts:[...]}.
    if isinstance(data, dict):
        data = data.get("hosts") if isinstance(data.get("hosts"), list) else [data]
    if not isinstance(data, list):
        return {"nodes": nodes, "edges": edges}

    for hostrec in data:
        if not isinstance(hostrec, dict):
            continue
        host = hostrec.get("host") or hostrec.get("ip") or hostrec.get("target")
        if not host:
            continue
        vulns = hostrec.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            continue

        for idx, v in enumerate(vulns):
            if not isinstance(v, dict):
                continue
            osvdb = v.get("OSVDB") or v.get("osvdb") or v.get("id")
            url = v.get("url")
            msg = v.get("msg") or v.get("message") or ""

            key = "%s|%s|%s" % (osvdb, url, idx)
            finding_id = "finding:nikto:%s" % (osvdb or idx)
            if finding_id in seen:
                finding_id = "finding:nikto:%s:%s" % (osvdb or idx, key.__hash__())
            if finding_id in seen:
                continue
            seen.add(finding_id)

            props = {
                "severity": "info",
                "status": "unconfirmed",
                "evidence": str(msg)[:500],
                "source": SOURCE_TOOL,
            }
            if osvdb:
                props["osvdb"] = str(osvdb)

            nodes.append({
                "id": finding_id,
                "type": "finding",
                "label": ("nikto: %s" % msg[:80]).strip() or "nikto finding",
                "scope": "unknown",
                "props": props,
                "source_tool": SOURCE_TOOL,
            })

            tid = _target_id(host, url)
            if tid:
                edges.append({
                    "source": finding_id,
                    "target": tid,
                    "rel": "affects",
                })

    return {"nodes": nodes, "edges": edges}
