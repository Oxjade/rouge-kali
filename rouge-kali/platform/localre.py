#!/usr/bin/env python3
"""Local binary reverse-engineering into the engagement graph.

Give it a binary (Windows PE, ELF, whatever ``file`` can identify) and it runs
read-only static analysis -- never executing the sample -- then writes artifact
and summary-finding nodes into a graph the dashboard renders:

    python3 localre.py --bin sample.exe --graph ~/rouge-kali-state/x/graph.json

Tools used when present: ``file``, ``sha256sum`` (via hashlib), ``objdump``,
``readelf``, ``strings``, the Python ``pefile`` module, and (with ``--deep``)
Ghidra's ``analyzeHeadless``. All output is written under the artifacts root so
the dashboard's ``/api/artifact`` viewer can serve it.
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from core.graph import Graph  # noqa: E402
from core.schema import make_id  # noqa: E402

DEFAULT_STATE = Path(os.path.expanduser("~")) / "rouge-kali-state"
TOOL_TIMEOUT = 180
DEEP_TIMEOUT = 900


def _safe(name):
    return "".join(c if (c.isalnum() or c in ".-_") else "_" for c in str(name))


def _run(argv, timeout):
    """Run a static-analysis command; return (text, error). Never executes input."""
    if shutil.which(argv[0]) is None:
        return None, "tool missing: %s" % argv[0]
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)
    return (cp.stdout or "") + (cp.stderr or ""), None


def _kind(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return "unknown"
    if head[:2] == b"MZ":
        return "PE"
    if head == b"\x7fELF":
        return "ELF"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    return "unknown"


def _sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _pefile_meta(path):
    """Best-effort PE metadata via the ``pefile`` module (no execution)."""
    try:
        import pefile  # noqa: F401
    except Exception:
        return None
    try:
        pe = pefile.PE(path, fast_load=True)
        meta = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "sections": len(pe.sections),
            "section_names": [s.Name.rstrip(b"\x00").decode("latin-1")
                              for s in pe.sections][:16],
            "entrypoint": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        }
        pe.parse_data_directories()
        dlls = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            dlls = [e.dll.decode("latin-1", "replace") for e in pe.DIRECTORY_ENTRY_IMPORT]
        meta["imported_dlls"] = dlls[:32]
        pe.close()
        return meta
    except Exception:
        return None


def _ghidra_headless():
    which = shutil.which("analyzeHeadless")
    if which:
        return which
    cand = "/usr/share/ghidra/support/analyzeHeadless"
    return cand if os.path.exists(cand) else None


def analyze(path, outdir, deep=False):
    """Statically analyze a binary and return {"nodes", "edges"}."""
    path = str(Path(path).expanduser().resolve())
    base = os.path.basename(path)
    sb = _safe(base)
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    kind = _kind(path)
    size = os.path.getsize(path) if os.path.isfile(path) else 0
    sha = _sha256(path)

    bin_id = make_id("artifact", "binary", sb)
    nodes = [{
        "id": bin_id,
        "type": "artifact",
        "label": "binary: %s" % base,
        "scope": "unknown",
        "props": {"path": path, "kind": kind, "size": size, "sha256": sha},
        "source_tool": "localre",
    }]
    edges = []

    file_txt, _ = _run(["file", path], TOOL_TIMEOUT)
    if file_txt:
        nodes[0]["props"]["description"] = file_txt.strip()[:300]

    steppers = []
    if kind == "PE":
        steppers = [("objdump-headers", ["objdump", "-x", path]),
                    ("objdump-disasm", ["objdump", "-d", "-M", "intel", path]),
                    ("strings", ["strings", "-n", "6", path])]
    elif kind == "ELF":
        steppers = [("readelf", ["readelf", "-a", path]),
                    ("objdump-disasm", ["objdump", "-d", "-M", "intel", path]),
                    ("strings", ["strings", "-n", "6", path])]
    else:
        steppers = [("strings", ["strings", "-n", "6", path])]

    meta = _pefile_meta(path) if kind == "PE" else None
    if meta:
        nodes[0]["props"]["pe"] = meta

    for name, argv in steppers:
        text, err = _run(argv, TOOL_TIMEOUT)
        if text is None:
            continue
        outp = outdir / ("%s.%s.txt" % (sb, name))
        try:
            outp.write_text(text)
        except OSError:
            continue
        aid = make_id("artifact", name, sb)
        nodes.append({
            "id": aid,
            "type": "artifact",
            "label": "%s: %s" % (name, base),
            "scope": "unknown",
            "props": {"tool": name, "output": str(outp), "path": path},
            "source_tool": "localre",
        })
        edges.append({"source": aid, "target": bin_id, "rel": "derived-from"})

    if deep:
        tool = _ghidra_headless()
        if tool:
            proj = outdir / "ghidra-project"
            proj.mkdir(parents=True, exist_ok=True)
            text, _err = _run([tool, str(proj), "localre", "-import", path,
                               "-deleteProject"], DEEP_TIMEOUT)
            if text is not None:
                outp = outdir / ("%s.ghidra.txt" % sb)
                try:
                    outp.write_text(text)
                    aid = make_id("artifact", "ghidra", sb)
                    nodes.append({
                        "id": aid, "type": "artifact",
                        "label": "ghidra: %s" % base, "scope": "unknown",
                        "props": {"tool": "ghidra", "output": str(outp), "path": path},
                        "source_tool": "localre",
                    })
                    edges.append({"source": aid, "target": bin_id,
                                  "rel": "derived-from"})
                except OSError:
                    pass

    evidence = "%s %dB sha256=%s" % (kind, size, sha)
    if meta:
        evidence += "; sections=%d dlls=%d" % (
            meta.get("sections", 0), len(meta.get("imported_dlls", [])))
    fid = make_id("finding", "static", sb)
    nodes.append({
        "id": fid,
        "type": "finding",
        "label": "Static metadata: %s" % base,
        "scope": "unknown",
        "props": {
            "severity": "info",
            "status": "confirmed",
            "vuln_class": "binary-metadata",
            "evidence": evidence,
        },
        "source_tool": "localre",
    })
    edges.append({"source": fid, "target": bin_id, "rel": "derived-from"})

    return {"nodes": nodes, "edges": edges}, outdir


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Static RE of a local binary into the engagement graph.")
    ap.add_argument("--bin", required=True, help="path to the binary to analyze")
    ap.add_argument("--graph", default=None,
                    help="engagement graph JSON to write (default: <state>/<name>/graph.json)")
    ap.add_argument("--state-dir", default=str(DEFAULT_STATE),
                    help="artifacts root / state dir (default: ~/rouge-kali-state)")
    ap.add_argument("--deep", action="store_true",
                    help="also run Ghidra analyzeHeadless (slow)")
    ap.add_argument("--feed", default=None,
                    help="optional live-feed log to append a line to")
    args = ap.parse_args(argv)

    bin_path = Path(args.bin).expanduser()
    if not bin_path.is_file():
        print(" [err ] not a file: %s" % bin_path)
        return 2
    base = os.path.basename(str(bin_path))
    sb = _safe(base)
    state = Path(args.state_dir).expanduser()
    outdir = state / sb
    graph_path = Path(args.graph).expanduser() if args.graph else outdir / "graph.json"

    if graph_path.exists():
        graph = Graph.load(str(graph_path))
    else:
        graph = Graph(target=base)

    result, outdir = analyze(str(bin_path), outdir, deep=args.deep)
    graph.merge(result)
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph.save(str(graph_path))

    if args.feed:
        from datetime import datetime, timezone
        try:
            Path(args.feed).parent.mkdir(parents=True, exist_ok=True)
            with open(args.feed, "a", encoding="utf-8") as fh:
                fh.write("%s localre %s +%dn/+%de\n" % (
                    datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    base, len(result["nodes"]), len(result["edges"])))
        except OSError:
            pass

    print("localre complete")
    print("  binary:  %s (%s)" % (bin_path, result["nodes"][0]["props"]["kind"]))
    print("  nodes:   +%d" % len(result["nodes"]))
    print("  edges:   +%d" % len(result["edges"]))
    print("  outdir:  %s" % outdir)
    print("  graph:   %s" % graph_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
