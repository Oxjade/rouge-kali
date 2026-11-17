#!/usr/bin/env python3
"""Agentic Whiteboard Platform — localhost dashboard server.

Standard library only (http.server, json, argparse, os). Serves the single-page
engagement-graph viewer and two JSON APIs the page polls:

  GET /            -> dashboard/static/index.html
  GET /api/graph   -> current engagement graph JSON
  GET /api/feed    -> {"lines": [...]} recent tool-run log lines

Binds 127.0.0.1 ONLY (never 0.0.0.0). Default port 8787.

See agentic-platform/CONTRACT.md §3.
"""

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MAX_ARTIFACT_BYTES = 512 * 1024
DEFAULT_ARTIFACTS_ROOT = os.path.join(os.path.expanduser("~"), "rouge-kali-state")

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(HERE, "static")
INDEX_HTML = os.path.join(STATIC_DIR, "index.html")

# Default graph: the repo sample, resolved relative to THIS file so the server
# works no matter what directory it is launched from.
DEFAULT_GRAPH = os.path.normpath(
    os.path.join(HERE, "..", "examples", "sample-graph.json")
)

# Populated from CLI args / env in main(); read by the handler.
CONFIG = {
    "graph_path": DEFAULT_GRAPH,
    "feed_path": None,
    "artifacts_root": DEFAULT_ARTIFACTS_ROOT,
}


def resolve_artifact(root, requested):
    """Resolve ``requested`` to a real file path only if it is inside ``root``.

    Returns the resolved absolute path, or None when the path is empty, escapes
    the artifacts root, or is not an existing regular file.
    """
    if not requested:
        return None
    root_real = os.path.realpath(os.path.expanduser(root))
    target = os.path.realpath(os.path.expanduser(requested))
    if target != root_real and not target.startswith(root_real + os.sep):
        return None
    if not os.path.isfile(target):
        return None
    return target


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "RougeKaliDashboard/1.0"

    # ---- low-level response helpers -------------------------------------
    def _send_bytes(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        # Dashboard is localhost-only; keep caches out of the way so polling
        # always sees fresh graph state.
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_json_error(self, message, status=404, **extra):
        payload = {"error": message}
        payload.update(extra)
        self._send_json(payload, status=status)

    # ---- routes ---------------------------------------------------------
    def do_GET(self):
        # Strip any query string / fragment.
        path = self.path.split("?", 1)[0].split("#", 1)[0]

        if path == "/" or path == "/index.html":
            return self._serve_index()
        if path == "/api/graph":
            return self._serve_graph()
        if path == "/api/feed":
            return self._serve_feed()
        if path == "/api/artifact":
            return self._serve_artifact()

        self._send_json_error("not found: %s" % path, status=404)

    # HEAD support (handy for health checks); reuses GET routing.
    def do_HEAD(self):
        self.do_GET()

    def _serve_index(self):
        try:
            with open(INDEX_HTML, "rb") as fh:
                body = fh.read()
        except OSError as exc:
            self._send_bytes(
                500,
                ("<h1>dashboard index.html missing</h1><pre>%s</pre>" % exc).encode(
                    "utf-8"
                ),
                "text/html; charset=utf-8",
            )
            return
        self._send_bytes(200, body, "text/html; charset=utf-8")

    def _serve_graph(self):
        path = CONFIG["graph_path"]
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return self._send_json_error(
                "graph file not found", status=404, path=path,
                nodes=[], edges=[],
            )
        except json.JSONDecodeError as exc:
            return self._send_json_error(
                "graph file is not valid JSON: %s" % exc, status=500,
                path=path, nodes=[], edges=[],
            )
        except OSError as exc:
            return self._send_json_error(
                "could not read graph file: %s" % exc, status=500,
                path=path, nodes=[], edges=[],
            )
        self._send_json(data)

    def _serve_feed(self):
        path = CONFIG["feed_path"]
        if not path or not os.path.isfile(path):
            return self._send_json({"lines": []})
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                # Keep it light: last 200 lines, newest last.
                lines = fh.read().splitlines()
            lines = [ln for ln in lines if ln.strip()][-200:]
        except OSError as exc:
            return self._send_json_error(
                "could not read feed file: %s" % exc, status=500,
                path=path, lines=[],
            )
        self._send_json({"lines": lines})

    def _serve_artifact(self):
        query = parse_qs(urlparse(self.path).query)
        requested = (query.get("path") or [""])[0]
        resolved = resolve_artifact(CONFIG["artifacts_root"], requested)
        if not resolved:
            return self._send_json_error(
                "artifact not found or outside the artifacts root",
                status=403, path=requested, root=CONFIG["artifacts_root"])
        try:
            with open(resolved, "rb") as fh:
                body = fh.read(MAX_ARTIFACT_BYTES)
        except OSError as exc:
            return self._send_json_error("could not read artifact: %s" % exc,
                                         status=500, path=resolved)
        self._send_bytes(200, body, "text/plain; charset=utf-8")

    # Quieter, single-line logging.
    def log_message(self, fmt, *args):
        pass


def main():
    parser = argparse.ArgumentParser(
        description="Localhost engagement-graph dashboard (stdlib only)."
    )
    parser.add_argument(
        "--graph",
        default=os.environ.get("GRAPH_PATH", DEFAULT_GRAPH),
        help="path to the engagement graph JSON (default: repo sample graph)",
    )
    parser.add_argument(
        "--feed",
        default=os.environ.get("FEED_PATH"),
        help="path to a tool-run log file for the LIVE FEED pane (optional)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("DASHBOARD_PORT", "8787")),
        help="port to bind on 127.0.0.1 (default: 8787)",
    )
    parser.add_argument(
        "--artifacts-root",
        default=os.environ.get("ARTIFACTS_ROOT", DEFAULT_ARTIFACTS_ROOT),
        help="only files under this dir can be viewed via /api/artifact "
             "(default: ~/rouge-kali-state)",
    )
    args = parser.parse_args()

    CONFIG["graph_path"] = os.path.abspath(os.path.expanduser(args.graph))
    CONFIG["feed_path"] = (
        os.path.abspath(os.path.expanduser(args.feed)) if args.feed else None
    )
    CONFIG["artifacts_root"] = os.path.abspath(
        os.path.expanduser(args.artifacts_root))

    # SECURITY: bind loopback only. Never expose this to the network.
    host = "127.0.0.1"
    httpd = ThreadingHTTPServer((host, args.port), DashboardHandler)
    print("Dashboard on http://127.0.0.1:%d" % args.port)
    print("  graph: %s" % CONFIG["graph_path"])
    if CONFIG["feed_path"]:
        print("  feed:  %s" % CONFIG["feed_path"])
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
