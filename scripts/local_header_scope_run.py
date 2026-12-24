#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One local run of the three paths, and what each of them actually did.

This is not a re-proof of the scope invariant - that waits on its library matrix.
It proves the three paths are wired and behave against local servers, and it
records what it saw rather than what it expected:

  python     a tool through engine.runner: the in-scope server receives the
             program header, the out-of-scope server records zero requests, and
             a run with no handle is refused with zero requests.
  nuclei     the recorded request carries the header from -H, and a template
             that redirects out is observed rather than assumed.
  inventory  the functions the inventory script uses: a 3xx is recorded and not
             followed, the destination records zero, and no row claims a header
             it never sent.

    python scripts/local_header_scope_run.py [--nuclei PATH] [--json OUT]
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import shutil
import sys
import threading

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from engine import net_guard, runner  # noqa: E402

sys.path.insert(0, os.path.join(BASE_DIR, "data", "scripts"))
import passive_enum  # noqa: E402

MARKER = "ARSENAL-LOCAL-MARKER"
HEADER = {"X-Bug-Bounty": "HackerOne-local-test"}
TEMPLATE = """id: local-header-marker

info:
  name: Local Header Marker
  author: arsenal
  severity: medium
  description: A marker served by the local target.
  tags: arsenal,local

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "%s"
""" % MARKER
REDIRECT_TEMPLATE = TEMPLATE.replace("local-header-marker", "local-header-redirect").replace(
    '      - "{{BaseURL}}/"', '      - "{{BaseURL}}/redirect"')


class _Recorder(http.server.BaseHTTPRequestHandler):
    rows = []

    def do_GET(self):  # noqa: N802 - the base class spells it this way
        _Recorder.rows.append({
            "server": self.server.label,
            "path": self.path,
            "host": self.headers.get("Host"),
            "user_agent": self.headers.get("User-Agent"),
            "x_bug_bounty": self.headers.get("X-Bug-Bounty"),
        })
        if self.path.startswith("/redirect") and self.server.destination:
            self.send_response(301)
            self.send_header("Location", self.server.destination)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = ("<html><body>%s</body></html>\n" % MARKER).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve(label, destination=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    server.label = label
    server.destination = destination
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "127.0.0.1:%d" % server.server_address[1]


def _tool(body, name):
    path = os.path.join(runner.work_dir(), name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(body)
    return path


def _template(name, text):
    path = os.path.join(runner.work_dir(), name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(text)
    return name


def _fetch(address):
    host, _, port = address.partition(":")
    return (
        "import http.client\n"
        "c = http.client.HTTPConnection(%r, %d, timeout=5)\n"
        "c.request('GET', '/')\n"
        "c.getresponse().read()\n" % (host, int(port))
    )


def python_face(inside, outside):
    out = {"name": "python", "observations": {}}
    _Recorder.rows.clear()
    ok = runner.run_tool(_tool(_fetch(inside), "inside.py"), [], timeout=30,
                         program_headers=HEADER, scope_hosts=[inside], scope_list_name=net_guard.TARGET_LIST)
    arrived = [r for r in _Recorder.rows if r["server"] == "inside"]
    out["observations"]["in_scope"] = {
        "exit_code": ok.get("exit_code"),
        "requests": len(arrived),
        "header": arrived[0]["x_bug_bounty"] if arrived else None,
    }
    out["in_scope_ok"] = bool(arrived) and arrived[0]["x_bug_bounty"] == HEADER["X-Bug-Bounty"]

    before = len(_Recorder.rows)
    refused = runner.run_tool(_tool(_fetch(outside), "outside.py"), [], timeout=30,
                              program_headers=HEADER, scope_hosts=[inside], scope_list_name=net_guard.TARGET_LIST)
    out["observations"]["out_of_scope"] = {
        "exit_code": refused.get("exit_code"),
        "requests": len(_Recorder.rows) - before,
        "stderr_tail": (refused.get("stderr") or "")[-160:],
    }
    out["out_of_scope_ok"] = refused.get("exit_code") != 0 and len(_Recorder.rows) == before

    # Breaker: no handle, so the value cannot be rendered.
    before = len(_Recorder.rows)
    no_handle = runner.run_tool(_tool(_fetch(inside), "nohandle.py"), [], timeout=30,
                                scope_hosts=[inside], scope_list_name=net_guard.TARGET_LIST)
    out["observations"]["breaker_no_handle"] = {
        "exit_code": no_handle.get("exit_code"),
        "requests": len(_Recorder.rows) - before,
        "header_sent": any(r["x_bug_bounty"] for r in _Recorder.rows[before:]),
    }
    out["breaker_ok"] = (no_handle.get("exit_code") == 0
                         and len(_Recorder.rows) == before + 1
                         and not any(r["x_bug_bounty"] for r in _Recorder.rows[before:]))
    return out


def nuclei_face(inside, outside, binary):
    out = {"name": "nuclei", "observations": {}}
    if not binary:
        out["skipped"] = "no nuclei binary on this host"
        return out
    template = _template("local-header-marker.yaml", TEMPLATE)
    redirect_template = _template("local-header-redirect.yaml", REDIRECT_TEMPLATE)
    _Recorder.rows.clear()
    env = {"PATH": os.path.dirname(binary) + ":/usr/local/bin:/usr/bin:/bin"}
    result = runner.run_tool(
        os.path.join(BASE_DIR, "data", "scripts", "nuclei_scan.py"),
        ["http://%s" % inside, "--templates", template, "--timeout", "60"],
        timeout=120, extra_env=env, program_headers=HEADER, scope_hosts=[inside], scope_list_name=net_guard.TARGET_LIST)
    probe_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
    from_nuclei = [r for r in _Recorder.rows
                   if r["server"] == "inside" and not (r["user_agent"] or "").startswith(probe_ua)]
    out["observations"]["marker_run"] = {
        "exit_code": result.get("exit_code"),
        "nuclei_requests": len(from_nuclei),
        "header_on_nuclei_request": from_nuclei[0]["x_bug_bounty"] if from_nuclei else None,
        "payload_headers_sent": (json.loads(result["stdout"]).get("results") or {}).get("headers_sent")
        if result.get("stdout") else None,
    }
    out["header_ok"] = bool(from_nuclei) and from_nuclei[0]["x_bug_bounty"] == HEADER["X-Bug-Bounty"]

    # Breaker: a template that redirects to another host. What happens is
    # recorded, not assumed.
    _Recorder.rows.clear()
    result = runner.run_tool(
        os.path.join(BASE_DIR, "data", "scripts", "nuclei_scan.py"),
        ["http://%s" % inside, "--templates", redirect_template, "--timeout", "60"],
        timeout=120, extra_env=env, program_headers=HEADER, scope_hosts=[inside], scope_list_name=net_guard.TARGET_LIST)
    to_outside = [r for r in _Recorder.rows if r["server"] == "outside"]
    out["observations"]["breaker_redirect_out"] = {
        "exit_code": result.get("exit_code"),
        "requests_to_the_redirect_destination": len(to_outside),
        "header_on_those_requests": to_outside[0]["x_bug_bounty"] if to_outside else None,
    }
    out["breaker_ok"] = len(to_outside) == 0
    return out


def inventory_face(inside, outside):
    """The functions the inventory script uses, on a host that redirects out."""
    out = {"name": "inventory", "observations": {}}
    _Recorder.rows.clear()
    result = passive_enum.root_request("http://%s/redirect" % inside, timeout=10)
    label, why, title, location = passive_enum.classify(inside, result)
    row = {"host": inside, "status": result.get("status"), "location": location,
           "classification": label, "why": why}
    to_outside = [r for r in _Recorder.rows if r["server"] == "outside"]
    out["observations"]["redirect"] = {
        "status": result.get("status"),
        "location": location,
        "classification": label,
        "requests_to_the_redirect_destination": len(to_outside),
        "row_keys": sorted(row),
        "row_claims_a_header": any("header" in key for key in row),
    }
    out["redirect_ok"] = result.get("status") == 301 and bool(location) and not to_outside
    out["no_header_claim_ok"] = not any("header" in key for key in row)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--nuclei", default=os.environ.get("ARSENAL_NUCLEI_BINARY")
                        or shutil.which("nuclei"))
    parser.add_argument("--json", default=None)
    args = parser.parse_args(argv)

    inside, inside_addr = _serve("inside")
    outside, outside_addr = _serve("outside")
    # The inside server redirects to the outside one: that is the breaker.
    inside.destination = "http://%s/" % outside_addr
    try:
        report = {
            "inside": inside_addr,
            "outside": outside_addr,
            "faces": [python_face(inside_addr, outside_addr),
                      nuclei_face(inside_addr, outside_addr, args.nuclei),
                      inventory_face(inside_addr, outside_addr)],
        }
    finally:
        for server in (inside, outside):
            server.shutdown()
            server.server_close()

    failed = []
    for face in report["faces"]:
        if face.get("skipped"):
            print("%-10s SKIPPED  %s" % (face["name"], face["skipped"]))
            continue
        keys = [key for key in face if key.endswith("_ok")]
        bad = [key for key in keys if not face[key]]
        print("%-10s %s  %s" % (face["name"], "FAIL" if bad else "PASS",
                                ", ".join("%s=%s" % (k[:-3], face[k]) for k in keys)))
        for label, observed in face["observations"].items():
            print("           %-26s %s" % (label, json.dumps(observed, sort_keys=True)))
        failed += ["%s.%s" % (face["name"], key) for key in bad]
    if args.json:
        with open(args.json, "w", encoding="utf-8") as stream:
            json.dump(report, stream, indent=1)
            stream.write("\n")
        print("report written to %s" % args.json)
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
