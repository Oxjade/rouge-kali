"""Parser for sqlmap output (log text or an --output-dir tree).

sqlmap has no stable machine format, so this is a best-effort text parser: it
scans the log(s) for the "injection point(s)" block and emits one finding node
per (parameter, technique) pair, linked with an ``affects`` edge to the target
endpoint when the URL can be recovered. Unrecognised input yields no nodes.
"""
import os
import re

SOURCE_TOOL = "sqlmap"

_PARAM_RE = re.compile(r"^\s*Parameter:\s*(\S+)\s*\(([^)]+)\)")
_TYPE_RE = re.compile(r"^\s*Type:\s*(.+?)\s*$")
_PAYLOAD_RE = re.compile(r"^\s*Payload:\s*(.+?)\s*$")
_TARGET_RE = re.compile(r"(?:Target URL|URI|target url):\s*(\S+)")
_MAX_READ = 8 * 1024 * 1024


def _gather_text(path):
    """Return concatenated text from a file, or from every text file under a dir."""
    if os.path.isfile(path):
        try:
            with open(path, "r", errors="ignore") as fh:
                return fh.read(_MAX_READ)
        except OSError:
            return ""
    if not os.path.isdir(path):
        return ""
    chunks = []
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            # Skip sqlmap's binary session store / CSV dumps.
            if name.endswith((".sqlite", ".db")):
                continue
            fp = os.path.join(root, name)
            try:
                with open(fp, "r", errors="ignore") as fh:
                    part = fh.read(_MAX_READ - total)
            except OSError:
                continue
            if part:
                chunks.append(part)
                total += len(part)
            if total >= _MAX_READ:
                return "\n".join(chunks)
    return "\n".join(chunks)


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-") or "x"


def parse(path):
    """Parse sqlmap log text / output dir into {"nodes": [...], "edges": [...]}."""
    nodes = []
    edges = []
    seen = set()

    text = _gather_text(path)
    if not text:
        return {"nodes": nodes, "edges": edges}

    target = None
    m = _TARGET_RE.search(text)
    if m:
        target = m.group(1)

    param = None
    technique = None
    payload = None

    def emit():
        nonlocal technique, payload
        if not param or not technique:
            return
        fid = "finding:sqlmap:%s:%s" % (_slug(param), _slug(technique))
        if fid in seen:
            technique = None
            payload = None
            return
        seen.add(fid)
        evidence = "parameter %s (%s) technique %s" % (param, param_type or "?", technique)
        if payload:
            evidence += "; payload: " + str(payload)[:300]
        nodes.append({
            "id": fid,
            "type": "finding",
            "label": "SQL injection: %s (%s)" % (param, technique),
            "scope": "unknown",
            "props": {
                "severity": "high",
                "status": "unconfirmed",
                "cwe": "CWE-89",
                "vuln_class": "sqli",
                "evidence": evidence,
            },
            "source_tool": SOURCE_TOOL,
        })
        if target:
            tid = ("endpoint:%s" % target) if "://" in target else ("host:%s" % target)
            edges.append({"source": fid, "target": tid, "rel": "affects"})
        technique = None
        payload = None

    param_type = None
    for line in text.splitlines():
        mp = _PARAM_RE.match(line)
        if mp:
            emit()
            param = mp.group(1)
            param_type = mp.group(2)
            continue
        if param is None:
            continue
        mt = _TYPE_RE.match(line)
        if mt:
            emit()
            technique = mt.group(1).strip()
            continue
        mpay = _PAYLOAD_RE.match(line)
        if mpay:
            payload = mpay.group(1).strip()
            # Payload closes the (technique, payload) pair.
            emit()
            continue

    emit()
    return {"nodes": nodes, "edges": edges}
