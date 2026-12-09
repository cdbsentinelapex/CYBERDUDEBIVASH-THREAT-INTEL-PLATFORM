#!/usr/bin/env python3
"""Serve commercial/r11/staged over the repository root on 127.0.0.1 so staged pages can be audited next to the unchanged R10 pages. Read-only; never binds a public address."""
import http.server, os, sys
from pathlib import Path
REPO = Path(__file__).resolve().parents[3]; DIST = REPO / "commercial" / "r11" / "staged"
class H(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        p = path.split("?", 1)[0].split("#", 1)[0].lstrip("/") or "public.html"
        if p == "index.html": p = "public.html"   # production serves the homepage alias from public.html
        for base in (DIST, REPO):
            f = (base / p).resolve()
            if f.is_file() and (base in f.parents or f == base): return str(f)
        return str(REPO / "404.html")
    def log_message(self, *a): pass
if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8811
    http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
