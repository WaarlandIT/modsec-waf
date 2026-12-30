#!/usr/bin/env python3
"""Fixture HTTP server for the sync tests (P7: no live GitHub).

Serves a tarball from a directory or a fixed status code, like codeload does:

    GET /rules.tar.gz  ->  200 and the tarball of a ruleset tree

Usage:
    fixture_server.py --tree DIR --port 0
prints the chosen port on stdout and serves until killed.

The tests start this in a thread via make_server() so they can also flip the
response (status code, tarball bytes) between sync cycles.
"""

from __future__ import annotations

import argparse
import io
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def tarball_bytes(tree: Path) -> bytes:
    """Tar a repo tree with the same single top-level prefix codeload uses."""
    buf = io.BytesIO()
    prefix = tree.name + "-main"
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path in sorted(tree.rglob("*")):
            arcname = f"{prefix}/{path.relative_to(tree).as_posix()}"
            tar.add(path, arcname=arcname, recursive=False)
    return buf.getvalue()


class RulesetServer:
    """Tiny HTTP server: serves self.payload with self.status on every GET."""

    def __init__(self, tree: Path | None = None, payload: bytes | None = None,
                 status: int = 200, port: int = 0):
        self.payload = payload if payload is not None else tarball_bytes(tree)
        self.status = status
        self.requests = 0
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - http.server API
                server.requests += 1
                self.send_response(server.status)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(server.payload)))
                self.end_headers()
                self.wfile.write(server.payload)

            def log_message(self, *args):  # silence the test output
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/rules.tar.gz"

    def start(self) -> "RulesetServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, type=Path)
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()
    srv = RulesetServer(args.tree, port=args.port).start()
    print(srv.port, flush=True)
    srv.thread.join()


if __name__ == "__main__":
    main()
