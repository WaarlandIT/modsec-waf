#!/usr/bin/env python3
"""HTTP fixture server for e2e sync tests: bind all interfaces so a container
can reach it through host.docker.internal. Serves one tarball on any path."""

from __future__ import annotations

import http.server
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture_server import tarball_bytes  # noqa: E402


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--port", type=int, default=0)
    a = ap.parse_args()
    tree = Path(a.tree)
    port = a.port
    payload = tarball_bytes(tree)

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
    srv.serve_forever()


if __name__ == "__main__":
    main()
