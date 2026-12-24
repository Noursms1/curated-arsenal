# -*- coding: utf-8 -*-
"""The local proof: the guard, the header and the inventory script, against a recorder.

Every assertion is on what the receiving server saw, not on a client raising, because a
client that raises after the bytes went out would pass a test written the other way round.

Three faces, as the owner named them:

  python      a request through requests, which is built on urllib3 and therefore walks
              past a patch on http.client unless the guard also patches urllib3's connect
  nuclei      the scanner's own request path
  inventory   scripts/inventory_scan.py itself, under the same guard and the same headers

The nuclei face needs a nuclei binary. Where there is none it is skipped with that reason
written down, and the experiment record states which faces actually ran on the host.
"""
from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import net_guard, program_headers, runner  # noqa: E402

HANDLE = "proof-handle"
INVENTORY = os.path.join(ROOT, "scripts", "inventory_scan.py")


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802 - the base class spells it this way
        _Recorder.seen.append({
            "host": self.headers.get("Host"),
            "path": self.path,
            "x-bug-bounty": self.headers.get("X-Bug-Bounty"),
            "user-agent": self.headers.get("User-Agent"),
        })
        body = b"<html><title>recorder</title></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "127.0.0.1:%d" % server.server_address[1]


def _built():
    """The headers the profile builds for this program, as a record may carry them."""
    from engine import program_profiles

    profile = program_profiles.get_profile("grab")
    block = program_profiles.required_headers(profile, handle=HANDLE)
    assert block["problems"] == [], block["problems"]
    return block["headers"], program_headers.record_safe(block["headers"])


def _write(name, body):
    path = os.path.join(runner.work_dir(), name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(body)
    return path


def _requests_script(address):
    return (
        "import requests\n"
        "response = requests.get('http://%s/', timeout=5)\n"
        "print(response.status_code)\n" % address
    )


def test_the_python_face_carries_the_header_and_an_out_of_scope_host_is_never_reached():
    inside, inside_addr = _serve()
    outside, outside_addr = _serve()
    built, _recorded = _built()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write("proof_python.py", _requests_script(inside_addr)), [],
            timeout=60, program_headers=built, scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr])
        assert result["exit_code"] == 0, result["stderr"][:500]
        arrived = [row for row in _Recorder.seen if row["host"] == inside_addr]
        assert arrived, "the in-scope request never arrived: %r" % (_Recorder.seen,)
        assert arrived[0]["x-bug-bounty"] == built["X-Bug-Bounty"]

        before = len(_Recorder.seen)
        result = runner.run_tool(
            _write("proof_python_outside.py", _requests_script(outside_addr)), [],
            timeout=60, program_headers=built, scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr])
        assert result["exit_code"] != 0, "a request to a host outside the scope was allowed"
        assert len(_Recorder.seen) == before, (
            "a request reached the out-of-scope host: %r" % (_Recorder.seen[before:],))
    finally:
        for server in (inside, outside):
            server.shutdown()
            server.server_close()


def test_the_inventory_script_carries_the_header_and_records_what_it_built():
    inside, inside_addr = _serve()
    built, recorded = _built()
    try:
        _Recorder.seen.clear()
        out = os.path.join(runner.work_dir(), "proof-inventory.json")
        if os.path.exists(out):
            os.remove(out)
        hosts_file = _write("proof-hosts.txt", inside_addr + "\n")
        result = runner.run_tool(
            INVENTORY, ["--hosts", hosts_file, "--program", "grab", "--handle", HANDLE,
                        "--per-minute", "600", "--scheme", "http", "--out", out],
            timeout=90, scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr])
        assert result["exit_code"] == 0, result["stderr"][:600]
        arrived = [row for row in _Recorder.seen if row["host"] == inside_addr]
        assert arrived, "the inventory script's request never arrived: %r" % (_Recorder.seen,)
        assert arrived[0]["x-bug-bounty"] == built["X-Bug-Bounty"]

        document = json.load(open(out))
        assert document["program"] == "grab"
        assert document["headers_built_for_sending"] == recorded
        row = document["rows"][0]
        assert row["headers_built_for_sending"] == recorded, (
            "the row does not carry the headers that were built for sending")
        assert row["http_request"].startswith("one root request"), row["http_request"]
        assert row["identification_header"].startswith("built for sending"), row["identification_header"]
    finally:
        inside.shutdown()
        inside.server_close()


def test_the_inventory_script_refuses_to_run_with_no_program_named():
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        out = os.path.join(runner.work_dir(), "proof-noprogram.json")
        hosts_file = _write("proof-hosts-noprogram.txt", inside_addr + "\n")
        result = runner.run_tool(
            INVENTORY, ["--hosts", hosts_file, "--per-minute", "600", "--scheme", "http", "--out", out],
            timeout=60, scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr])
        assert result["exit_code"] != 0, "the inventory ran with no program named"
        assert "--program" in result["stderr"], result["stderr"][:300]
        assert not _Recorder.seen, "it sent a request before refusing: %r" % (_Recorder.seen,)
    finally:
        inside.shutdown()
        inside.server_close()


def _nuclei_binary():
    return os.environ.get("ARSENAL_NUCLEI_BINARY") or shutil.which("nuclei")


@pytest.mark.skipif(_nuclei_binary() is None,
                    reason="no nuclei binary on this host: the scanner face did not run here")
def test_the_nuclei_face_carries_the_header():
    """nuclei is a compiled scanner, so the Python guard cannot reach its socket. What this
    proves is narrower and is written as such: the header we hand it arrives on its request."""
    inside, inside_addr = _serve()
    built, _recorded = _built()
    try:
        _Recorder.seen.clear()
        command = [_nuclei_binary(), "-u", "http://%s/" % inside_addr, "-silent",
                   "-no-color", "-H", "X-Bug-Bounty: %s" % built["X-Bug-Bounty"]]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=120)
        assert completed.returncode == 0, completed.stderr[-400:]
        arrived = [row for row in _Recorder.seen if row["host"] == inside_addr]
        assert arrived, "nuclei's request never arrived: %r" % (_Recorder.seen,)
        assert arrived[0]["x-bug-bounty"] == built["X-Bug-Bounty"]
    finally:
        inside.shutdown()
        inside.server_close()


def test_the_record_was_written_against_this_profile_and_this_snapshot():
    """The drift guard: the proof is about a version of the profile, so a profile that moved
    makes the record stale rather than quietly still true."""
    import hashlib

    from engine import program_profiles

    path = os.path.join(ROOT, "cases", "grab-local-experiment.json")
    record = json.load(open(path, encoding="utf-8"))
    profile_file = os.path.join(ROOT, "config", "program_profiles.json")
    with open(profile_file, "rb") as stream:
        assert record["profile"]["file_sha256"] == hashlib.sha256(stream.read()).hexdigest(), (
            "config/program_profiles.json changed since the local proof was recorded: "
            "re-run python scripts/local_proof_record.py")
    canonical = json.dumps(program_profiles.get_profile("grab"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    assert record["profile"]["programs_grab_sha256"] == hashlib.sha256(canonical).hexdigest()
    policy = os.path.join(ROOT, "data", "policies", "grab.md")
    with open(policy, "rb") as stream:
        assert record["snapshot"]["sha256"] == hashlib.sha256(stream.read()).hexdigest()


def test_a_face_that_did_not_run_is_never_recorded_as_a_pass():
    record = json.load(open(os.path.join(ROOT, "cases", "grab-local-experiment.json"), encoding="utf-8"))
    assert set(record["faces"]) == {"python", "inventory", "nuclei"}
    for name, face in record["faces"].items():
        assert face["outcome"] in ("ran and passed", "ran and failed", "did not run", "not run on this host"), (name, face)
        if face["outcome"] in ("did not run", "not run on this host"):
            assert face.get("reason"), "%s did not run and does not say why" % name
        if face["outcome"] == "not run on this host":
            cited = face.get("run_elsewhere") or {}
            assert cited.get("commit") and cited.get("document"), (
                "%s did not run here and cites no run elsewhere: a face absent from this host is not a face absent" % name)
        if face["outcome"] == "ran and failed":
            raise AssertionError("%s is recorded as failing: %r" % (name, face.get("output", "")[-300:]))
