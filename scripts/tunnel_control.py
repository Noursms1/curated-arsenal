#!/usr/bin/env python3
"""A public host for the length of one check, then gone.

    python3 scripts/tunnel_control.py

`advanced_scanner` refuses loopback and private targets, and that refusal is
right: a port scan belongs to the owner of the host. Proving the tool therefore
needs a public hostname we own, and publishing a page under the user's name is
not something this repository should do to run a test.

This starts a throwaway HTTP server, exposes it through an SSH reverse tunnel
(no account, no install, the URL dies with the process), scans it on the one
port the URL names, and tears everything down. The page carries no data.

If the tunnel cannot be established the control reports `cannot_determine` with
the reason rather than a green.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts", "advanced_scanner.py")
URL_RE = re.compile(r"https://[a-z0-9.-]+\.lhr\.life")
TUNNEL_HOST = "nokey@localhost.run"


class Page(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        body = b"<html><body>arsenal control</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def open_tunnel(port, log_path, wait=45):
    process = subprocess.Popen(
        ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "ExitOnForwardFailure=yes", "-R", "80:localhost:%d" % port, TUNNEL_HOST],
        stdout=open(log_path, "w"), stderr=subprocess.STDOUT,
    )
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(2)
        try:
            with open(log_path, encoding="utf-8", errors="ignore") as handle:
                found = URL_RE.search(handle.read())
        except OSError:
            found = None
        if found:
            return process, found.group(0)
    return process, None


def control():
    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log_path = os.path.join(tempfile.gettempdir(), "arsenal-tunnel.log")
    process, url = open_tunnel(port, log_path)
    try:
        if not url:
            return {"control": "cannot_determine",
                    "reason": "the tunnel did not come up; see %s" % log_path}
        env = dict(os.environ, ARSENAL_SCAN_PORTS="443")
        done = subprocess.run([sys.executable, TOOL, url + "/"], capture_output=True,
                              text=True, timeout=120, cwd=ROOT, env=env)
        text = done.stdout + done.stderr
        start = text.find("{")
        payload, _ = json.JSONDecoder().raw_decode(text[start:]) if start >= 0 else ({}, 0)
    finally:
        process.terminate()
        server.shutdown()
        server.server_close()
    titles = [str(item.get("title") or item.get("detail")) for item in payload.get("findings", [])]
    return {
        "control": "ok" if payload.get("requests_sent") and titles else "failed",
        "url": url,
        "requests_sent": payload.get("requests_sent"),
        "findings": titles[:6],
        "open_ports": [p.get("port") for p in (payload.get("open_ports") or [])],
    }


def main():
    result = control()
    print(json.dumps(result, indent=1))
    return 0 if result["control"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
