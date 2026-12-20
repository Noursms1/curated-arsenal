#!/usr/bin/env python3
"""The control for the org secret scanner: a fake GitHub that holds one secret.

    python3 scripts/github_control.py

The tool could only be pointed at the live GitHub, and our token cannot read an
org's code search, so it had no positive control: it reported nothing and there
was no way to tell "nothing there" from "never looked". `ARSENAL_GITHUB_API`
now redirects the same code at this server, which serves two repositories - one
whose commit patch carries a planted credential, one whose patch carries none.
A scanner that cannot find the first is not a scanner, and one that reports the
second is worse.
"""
import json
import os
import subprocess
import sys
import threading
import secrets as _secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "data", "scripts", "github_secret_scanner_search_org_repos_f.py")
ORG = "arsenal-control"

CLEAN_PATCH = "+import os\n+\n+def handler(request):\n+    return os.environ.get('API_KEY')\n"


def planted_patch():
    key = "AKIA" + "".join(_secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    return "+AWS_ACCESS_KEY_ID = '%s'\n+DEBUG = False\n" % key


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        if path == "/orgs/%s/repos" % ORG:
            # The scanner reads the repository's `name`, not its `full_name`: a
            # fake that answers only `full_name` makes every repository vanish
            # without a request or a diagnostic, which is how a control can look
            # clean while proving nothing.
            return self._json([
                {"name": "planted", "full_name": "%s/planted" % ORG},
                {"name": "clean", "full_name": "%s/clean" % ORG},
            ])
        if path.startswith("/repos/%s/" % ORG):
            parts = path.strip("/").split("/")
            repo = parts[2] if len(parts) > 2 else ""
            if len(parts) == 4 and parts[3] == "commits":
                return self._json([{"sha": "c0ffee"}])
            if len(parts) == 5 and parts[3] == "commits":
                patch = planted_patch() if repo == "planted" else CLEAN_PATCH
                # The finding's location carries the filename and not the
                # repository, so the filename is what tells the two apart.
                return self._json({"files": [{"filename": "%s_config.py" % repo, "patch": patch}]})
            return self._json({"message": "Not Found"}, 404)
        return self._json({"message": "Not Found"}, 404)


def control():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        env = dict(os.environ, ARSENAL_GITHUB_API=base)
        done = subprocess.run([sys.executable, TOOL, "--org", ORG, "--token", "control"],
                              capture_output=True, text=True, timeout=120, cwd=ROOT, env=env)
        text = done.stdout + done.stderr
        start = text.find("{")
        payload, _ = json.JSONDecoder().raw_decode(text[start:]) if start >= 0 else ({}, 0)
    finally:
        server.shutdown()
        server.server_close()
    findings = payload.get("findings", [])
    # The report's rows carry the location inside the title and detail, not a
    # `repo` field: matching on a key that does not exist made this control
    # report zero while the scanner had found the planted key.
    def mentions(row, name):
        return name in json.dumps(row)

    planted = [f for f in findings if mentions(f, "planted")]
    clean = [f for f in findings if mentions(f, "clean")]
    return {
        "control": "ok" if planted and not clean else "failed",
        "status": payload.get("status"),
        "planted_findings": len(planted),
        "clean_findings": len(clean),
        "requests_sent": payload.get("requests_sent"),
    }


def main():
    result = control()
    print(json.dumps(result, indent=1))
    return 0 if result["control"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
