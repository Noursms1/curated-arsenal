# -*- coding: utf-8 -*-
"""The guard's own log: every connection it judged, allowed and refused alike.

The wave's request count comes from this log rather than from a counter kept beside the
rows, so the refused entry matters as much as the allowed one: a run that only counted
what it let out would read a refusal as "nothing happened". These tests use a real
connection against a recorder on this machine, so the entry comes from a judged
connection and not from a call to the logger.
"""
from __future__ import annotations

import http.server
import json
import os
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import net_guard, runner  # noqa: E402


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802 - the base class spells it this way
        _Recorder.seen.append(self.path)
        body = b"ok"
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


def _script(address):
    """A child that asks the guard for one connection and prints what it logged."""
    host, _, port = address.partition(":")
    return (
        "import json\n"
        "from engine import net_guard\n"
        "net_guard.reset_connections()\n"
        "outcome = 'sent'\n"
        "try:\n"
        "    import http.client\n"
        "    connection = http.client.HTTPConnection(%r, %d, timeout=5)\n"
        "    connection.request('GET', '/')\n"
        "    connection.getresponse().read()\n"
        "except Exception as exc:\n"
        "    outcome = type(exc).__name__\n"
        "print('RESULT ' + json.dumps({'outcome': outcome, 'entries': net_guard.connections()}))\n"
        % (host, int(port))
    )


def _run(address, scope, name, expected_hosts=None):
    path = os.path.join(runner.work_dir(), name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(_script(address))
    result = runner.run_tool(path, [], timeout=60,
                             scope_list_name=net_guard.TARGET_LIST, scope_hosts=scope,
                             expected_hosts=expected_hosts)
    assert result["exit_code"] == 0, result["stderr"][:600]
    line = [row for row in result["stdout"].splitlines() if row.startswith("RESULT ")]
    assert line, "the child printed no result: %r" % (result["stdout"][-400:],)
    return json.loads(line[-1][len("RESULT "):])


def test_an_allowed_connection_is_logged_once_with_its_verdict():
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        reported = _run(inside_addr, [inside_addr], "allowed.py")
        assert reported["outcome"] == "sent", reported
        entries = reported["entries"]
        assert len(entries) == 1, "one request is one judged connection: %r" % (entries,)
        entry = entries[0]
        assert entry["verdict"] == "allowed"
        assert entry["host"] == "127.0.0.1"
        assert entry["port"] == int(inside_addr.split(":")[1])
        assert entry["reason"] is None
        assert _Recorder.seen, "the allowed connection never reached the recorder"
    finally:
        inside.shutdown()
        inside.server_close()


def test_a_refused_connection_is_logged_with_its_reason_and_reaches_nothing():
    """The face that makes the count honest: a refusal is a judged connection too."""
    inside, inside_addr = _serve()
    outside, outside_addr = _serve()
    try:
        _Recorder.seen.clear()
        reported = _run(outside_addr, [inside_addr], "refused.py")
        assert reported["outcome"] != "sent", reported
        entries = reported["entries"]
        assert len(entries) == 1, "the refusal was not logged exactly once: %r" % (entries,)
        entry = entries[0]
        assert entry["verdict"] == "refused"
        assert entry["reason"], "a refusal is logged with its reason, not as a bare verdict"
        assert entry["port"] == int(outside_addr.split(":")[1])
        assert not _Recorder.seen, "the refused connection reached the server: %r" % (_Recorder.seen,)
    finally:
        for server in (inside, outside):
            server.shutdown()
            server.server_close()


def test_reset_empties_the_log_and_the_copy_a_caller_holds_is_not_the_log():
    net_guard.reset_connections()
    assert net_guard.connections() == []
    held = net_guard.connections()
    held.append({"host": "tampered"})
    assert net_guard.connections() == [], "connections() handed out the live list"


def test_the_log_is_the_same_from_both_ways_the_guard_is_imported():
    """A tool child imports the guard twice - `net_guard` from the bootstrap, because the
    engine directory is on its path, and `engine.net_guard` from the tool. A log stored on
    one module object reads empty in the other, and the count taken from the empty one
    looks like a run that sent nothing. This is that defect, held as a test."""
    import subprocess

    script = (
        "import json, sys\n"
        "sys.path.insert(0, %r)\n"
        "import net_guard\n"
        "from engine import net_guard as packaged\n"
        "net_guard.reset_connections()\n"
        "try:\n"
        "    net_guard.check('example.com', 443, ['127.0.0.1:1'], [])\n"
        "except Exception:\n"
        "    pass\n"
        "print(json.dumps({'top': net_guard.connections(), 'packaged': packaged.connections()}))\n"
        % os.path.join(ROOT, "engine")
    )
    completed = subprocess.run([sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr[-600:]
    reported = json.loads(completed.stdout.strip().splitlines()[-1])
    assert reported["top"], "the refusal was not logged at all"
    assert reported["top"] == reported["packaged"], (
        "the two ways of importing the guard keep two logs: %r" % (reported,))
    assert reported["packaged"][0]["verdict"] == "refused"


def test_the_module_can_be_imported_and_asked_before_anything_connects():
    """The log is defined above the function that appends to it, so nothing in the module
    can read it at import and find it missing."""
    import subprocess

    completed = subprocess.run(
        [sys.executable, "-c", "from engine import net_guard; print(net_guard.connections())"],
        cwd=ROOT, capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr[-400:]
    assert completed.stdout.strip() == "[]"


def test_a_refusal_names_which_of_the_two_it_was_and_the_words_differ():
    """Two refusals a reader must not confuse, told apart by the guard's own record.

    The first is the plan contradicting itself: the host it declares for its own fixture is
    not in the scope it declares. Nothing left the scope, and a person settles it. The
    second is an attempt to reach a host the plan never named: the attempt happened, and no
    decision afterwards makes it authorised. Same verdict, different cause, different words.
    """
    net_guard.reset_connections()
    plan_hosts = ["127.0.0.1"]
    scope = ["10.0.0.5"]

    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("127.0.0.1", 8000, scope, [], expected=plan_hosts)
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("example.test", 443, scope, [], expected=plan_hosts)

    declared, outside = net_guard.connections()
    assert declared["verdict"] == outside["verdict"] == "refused"
    assert declared["cause"] == net_guard.UNDECLARED_TARGET
    assert outside["cause"] == net_guard.OUTSIDE_APPROVED_SCOPE
    assert declared["reason"] != outside["reason"]
    assert "disagrees with itself" in declared["reason"]
    assert "outside the approved scope" in outside["reason"]
    assert declared["host"] == "127.0.0.1" and outside["host"] == "example.test"


def test_the_expected_hosts_name_a_refusal_and_never_allow_a_connection():
    """The list a plan declares its targets in must not be able to widen the scope."""
    net_guard.reset_connections()
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("127.0.0.1", 8000, ["10.0.0.5"], [], expected=["127.0.0.1"])
    assert net_guard.connections()[0]["verdict"] == "refused"

    # And with no scope at all: a declared target is still not an authorisation.
    net_guard.reset_connections()
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("127.0.0.1", 8000, [], [], expected=["127.0.0.1"])
    assert net_guard.connections()[0]["verdict"] == "refused"


def test_the_cause_reaches_the_child_and_its_log():
    """The end of the path: a child's guard log carries the cause of its refusal.

    The expected hosts travel in the environment the runner sets, so the tool's own guard
    writes the cause - not the parent, and not the sample writer.
    """
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        reported = _run(inside_addr, ["10.0.0.5"], "declared_target.py",
                        expected_hosts=["127.0.0.1"])
        assert reported["outcome"] != "sent", reported
        entry = reported["entries"][0]
        assert entry["verdict"] == "refused"
        assert entry["cause"] == net_guard.UNDECLARED_TARGET, entry
        assert not _Recorder.seen
    finally:
        inside.shutdown()
        inside.server_close()
