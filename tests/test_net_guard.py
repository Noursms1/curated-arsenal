# -*- coding: utf-8 -*-
"""The scope guard: a request to a host the run was not given never leaves.

Every assertion here is on the receiving server, not on the client raising: a
client that raises after the bytes went out would pass a test written the other
way round, and that is the failure this guard exists to stop.
"""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading

import pytest

from engine import net_guard, runner


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802 - the base class spells it this way
        _Recorder.seen.append({
            "host": self.headers.get("Host"),
            "path": self.path,
            "x-bug-bounty": self.headers.get("X-Bug-Bounty"),
        })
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


def _write_tool(body, name="tool.py"):
    path = os.path.join(runner.work_dir(), name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(body)
    return path


def _script(address, extra_headers=None):
    host, _, port = address.partition(":")
    headers = (", headers=" + json.dumps(extra_headers)) if extra_headers else ""
    return (
        "import http.client\n"
        "connection = http.client.HTTPConnection(%r, %d, timeout=5)\n"
        "connection.request('GET', '/', body=None%s)\n"
        "connection.getresponse().read()\n" % (host, int(port), headers)
    )


def test_the_header_reaches_the_in_scope_host_and_the_other_host_is_never_reached():
    inside, inside_addr = _serve()
    outside, outside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr)),
            [],
            timeout=30,
            program_headers={"X-Bug-Bounty": "HackerOne-nour"},
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr],
        )
        assert result["exit_code"] == 0, result["stderr"][:400]
        arrived = [row for row in _Recorder.seen if row["host"] == inside_addr]
        assert arrived, "the in-scope request never arrived: %r" % (_Recorder.seen,)
        assert arrived[0]["x-bug-bounty"] == "HackerOne-nour"

        before = len(_Recorder.seen)
        result = runner.run_tool(
            _write_tool(_script(outside_addr), name="outside.py"),
            [],
            timeout=30,
            program_headers={"X-Bug-Bounty": "HackerOne-nour"},
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr],
        )
        assert result["exit_code"] != 0, "the out-of-scope request was allowed"
        assert len(_Recorder.seen) == before, (
            "a request reached the out-of-scope host: %r" % (_Recorder.seen[before:],))
    finally:
        for server in (inside, outside):
            server.shutdown()
            server.server_close()


def test_the_out_of_scope_server_does_record_a_request_when_one_is_sent():
    """The control for the zero above: that server is recording, not deaf.

    Without this, "zero requests" would be satisfied by a server that never
    recorded anything, and the guard's best test would mean nothing.
    """
    inside, inside_addr = _serve()
    outside, outside_addr = _serve()
    try:
        _Recorder.seen.clear()
        # No scope guard at all: the out-of-scope host is in scope for this run.
        result = runner.run_tool(
            _write_tool(_script(outside_addr), name="control.py"),
            [],
            timeout=30,
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=[outside_addr],
        )
        assert result["exit_code"] == 0, result["stderr"][:400]
        arrived = [row for row in _Recorder.seen if row["host"] == outside_addr]
        assert arrived, "the control server recorded nothing even when reached"
    finally:
        for server in (inside, outside):
            server.shutdown()
            server.server_close()


def test_a_request_with_no_program_header_arrives_without_it():
    """The control for the header test: a run with no headers sends none.

    So the header the in-scope server saw above came from the program's
    requirement and not from something the tool always sends.
    """
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr), name="plain.py"),
            [],
            timeout=30,
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr],
        )
        assert result["exit_code"] == 0, result["stderr"][:400]
        arrived = [row for row in _Recorder.seen if row["host"] == inside_addr]
        assert arrived, "the in-scope request never arrived: %r" % (_Recorder.seen,)
        assert arrived[0]["x-bug-bounty"] is None
    finally:
        inside.shutdown()
        inside.server_close()


def test_no_scope_list_refuses_every_connection():
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr)),
            [],
            timeout=30,
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=[],
        )
        assert result["exit_code"] != 0, "a run with no scope list was allowed to connect"
        assert _Recorder.seen == [], (
            "a request went out with no scope list: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_a_request_that_claims_another_host_is_refused():
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr, {"Host": "evil.test"})),
            [],
            timeout=30,
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr],
        )
        assert result["exit_code"] != 0, "a request claiming another host was allowed"
        assert _Recorder.seen == [], (
            "the request arrived despite claiming another host: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_a_header_value_carrying_a_newline_never_reaches_the_server():
    """The handle-validation control, at the wire.

    A handle is user input and a header value is where it lands, so the check is
    not "the render refused" but "the server saw nothing": a value that ends the
    header and starts another must not arrive at all.
    """
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr), name="injected.py"),
            [],
            timeout=30,
            program_headers={"X-Bug-Bounty": "nour\r\nX-Injected: 1"},
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr],
        )
        assert result["exit_code"] != 0, "a header value with a newline was sent"
        assert _Recorder.seen == [], (
            "a request carrying an injected header arrived: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_requests_is_refused_too_not_only_the_stdlib_client():
    """urllib3 defines its own connect(), so a stdlib-only patch misses requests.

    Fifteen modules in this repository make their requests with requests. The
    check runs in a child process because installing the guard is process-wide:
    a test that installed it here would follow every other test in this session.
    """
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        program = (
            "import sys; sys.path.insert(0, %r)\n"
            "from engine import net_guard\n"
            "net_guard.install(['other.test:1'])\n"
            "import requests\n"
            "try:\n"
            "    requests.get('http://%s/', timeout=3)\n"
            "    print('sent')\n"
            "except Exception as exc:\n"
            "    print('refused', type(exc).__name__)\n"
            % (os.path.dirname(os.path.dirname(os.path.abspath(__file__))), inside_addr)
        )
        outcome = subprocess.run([sys.executable, "-c", program], capture_output=True,
                                 text=True, timeout=60)
        assert "refused" in outcome.stdout, outcome.stdout + outcome.stderr[:300]
        assert _Recorder.seen == [], (
            "requests reached an out-of-scope host: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_the_scope_is_set_per_request_and_cleared_after():
    """One process serves many requests, so the install-time list cannot answer.

    The child proves the three states in one run: a set scope allows the host it
    names, an empty scope refuses, and a cleared scope refuses - which is the
    fail-closed case, because a request that clears the scope must not fall back
    to whatever the process was installed with.
    """
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        program = (
            "import sys; sys.path.insert(0, %r)\n"
            "from engine import net_guard\n"
            "net_guard.install(['other.test:1', %r])\n"
            "import requests\n"
            "net_guard.set_scope([%r])\n"
            "requests.get('http://%s/', timeout=3)\n"
            "print('allowed')\n"
            "net_guard.set_scope([])\n"
            "try:\n"
            "    requests.get('http://%s/', timeout=3)\n"
            "    print('empty scope sent')\n"
            "except Exception:\n"
            "    print('empty scope refused')\n"
            "net_guard.clear_scope()\n"
            "try:\n"
            "    requests.get('http://%s/', timeout=3)\n"
            "    print('cleared scope sent')\n"
            "except Exception:\n"
            "    print('cleared scope refused')\n"
            % (os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
               inside_addr, inside_addr, inside_addr, inside_addr, inside_addr)
        )
        outcome = subprocess.run([sys.executable, "-c", program], capture_output=True,
                                 text=True, timeout=60)
        assert "allowed" in outcome.stdout, outcome.stdout + outcome.stderr[:400]
        assert "empty scope refused" in outcome.stdout
        assert "cleared scope refused" in outcome.stdout
        assert len(_Recorder.seen) == 1, (
            "only the in-scope request should have arrived: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_a_name_that_resolves_inward_is_refused_even_when_the_scope_names_it():
    """Scope over a name is not authorization to reach an internal network."""
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("localhost", 8080, ["localhost:8080"], [])
    # A literal entry is the only way a local target is reached, and it is the
    # shape the tests above use.
    assert net_guard.check("127.0.0.1", 8080, ["127.0.0.1:8080"], []) is None
    # A name that does not resolve is not inward: the connection fails on its own.
    assert net_guard.check("in-scope.test", 443, ["in-scope.test"], []) is None


def test_a_name_in_scope_that_resolves_inward_never_reaches_the_server():
    """The wire face of the same rule: the request does not go out."""
    inside, inside_addr = _serve()
    port = inside_addr.split(":")[1]
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script("localhost:%s" % port), name="inward.py"),
            [],
            timeout=30,
            scope_list_name=net_guard.TARGET_LIST, scope_hosts=["localhost:%s" % port],
        )
        assert result["exit_code"] != 0, "a name resolving to loopback was allowed"
        assert _Recorder.seen == [], (
            "a request reached loopback through a name: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_a_scope_cannot_be_widened_past_what_the_process_was_installed_with():
    """The coverage cannot be widened by the code it is covering.

    install() is the authorization. set_scope() is a request narrowing inside it.
    A set_scope carrying a host the process was never installed with is refused,
    and so is one that widens after a clear - the ceiling does not come back down
    because a request cleared its own scope.
    """
    inside, inside_addr = _serve()
    try:
        program = (
            "import sys; sys.path.insert(0, %r)\n"
            "from engine import net_guard\n"
            "net_guard.install([%r])\n"
            "net_guard.set_scope([%r])\n"
            "print('narrow ok')\n"
            "try:\n"
            "    net_guard.set_scope([%r, 'evil.test:1'])\n"
            "    print('widened')\n"
            "except net_guard.ScopeWidened:\n"
            "    print('widening refused')\n"
            "net_guard.clear_scope()\n"
            "try:\n"
            "    net_guard.set_scope(['evil.test:1'])\n"
            "    print('widened after clear')\n"
            "except net_guard.ScopeWidened:\n"
            "    print('widening refused after clear')\n"
            % (os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
               inside_addr, inside_addr, inside_addr)
        )
        outcome = subprocess.run([sys.executable, "-c", program], capture_output=True,
                                 text=True, timeout=60)
        assert "narrow ok" in outcome.stdout, outcome.stdout + outcome.stderr[:400]
        assert "widening refused" in outcome.stdout
        assert "widening refused after clear" in outcome.stdout
        assert "widened" not in outcome.stdout.replace("widening refused", "")
    finally:
        inside.shutdown()
        inside.server_close()


def test_a_run_with_no_scope_has_three_exits_and_not_a_blanket_refusal():
    """No scope refuses a program asset, passes a discovery source, and passes
    localhost only when the run says it was authorised for it."""
    entries = []
    allowlist = ["crt.sh", ".crt.sh"]

    # 1. a program target: refused, and the message says why.
    with pytest.raises(net_guard.OutOfScope) as refusal:
        net_guard.check("grab.com", 443, entries, allowlist, authorised=False)
    assert "no scope" in str(refusal.value)

    # 2. a named discovery source: passes.
    assert net_guard.check("crt.sh", 443, entries, allowlist, authorised=False) is None
    assert net_guard.check("logs.crt.sh", 443, entries, allowlist, authorised=False) is None

    # 3. localhost: refused without the authorisation, passed with it.
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("127.0.0.1", 8000, entries, allowlist, authorised=False)
    assert net_guard.check("127.0.0.1", 8000, entries, allowlist, authorised=True) is None
    assert net_guard.check("localhost", 8000, entries, allowlist, authorised=True) is None


def test_a_name_in_both_lists_resolves_as_the_program_asset():
    """The stricter reading wins: appearing in two lists is not a licence."""
    entries = []
    allowlist = ["crt.sh"]
    assert net_guard.classify("crt.sh", 443, entries, allowlist, authorised=True) == (
        net_guard.DISCOVERY_SOURCE)
    # With a scope that names it, the same host is a program asset, and a run
    # with no scope at all refuses it rather than reaching for the allowlist.
    assert net_guard.classify("crt.sh", 443, ["crt.sh"], allowlist, authorised=True) == (
        net_guard.PROGRAM_TARGET)
    # A program asset with no scope is refused even with the localhost
    # authorisation set: the authorisation is for localhost, not for a program.
    with pytest.raises(net_guard.OutOfScope) as refusal:
        net_guard.check("grab.com", 443, [], ["crt.sh"], authorised=True)
    assert "program target" in str(refusal.value)


def test_the_allowlist_permits_a_source_service_and_nothing_under_a_bare_name():
    entries = ["in-scope.test"]
    allowlist = ["crt.sh", ".crt.sh"]
    assert net_guard.check("crt.sh", 443, entries, allowlist) is None
    assert net_guard.check("logs.crt.sh", 443, entries, allowlist) is None
    for host in ("notcrt.sh", "crt.sh.evil.test", "evil.test"):
        with pytest.raises(net_guard.OutOfScope):
            net_guard.check(host, 443, entries, allowlist)


def test_an_address_is_checked_as_an_address():
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("10.1.2.3", 80, ["in-scope.test"], [])
    assert net_guard.check("10.1.2.3", 80, ["10.1.0.0/16"], []) is None
    assert net_guard.check("127.0.0.1", 8080, ["127.0.0.1:8080"], []) is None
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("127.0.0.1", 8081, ["127.0.0.1:8080"], [])


def test_the_child_reports_the_connections_its_guard_judged():
    """The count comes from the process that made the decision, not from the caller.

    The run's parent starts no connections itself, so a count read there is zero for every
    tool. The child writes its guard log on exit and the runner reads it before the
    directory goes.
    """
    inside, inside_addr = _serve()
    try:
        result = runner.run_tool(_write_tool(_script(inside_addr)), [], timeout=30,
                                 scope_list_name=net_guard.TARGET_LIST, scope_hosts=[inside_addr])
        assert result["exit_code"] == 0, result["stderr"][:400]
        assert result.get("connections") == 1, result.get("connections")
    finally:
        inside.shutdown()


def test_a_child_that_wrote_no_log_reports_none_rather_than_zero():
    """None is not zero: a missing count must not read as a passing one."""
    inside, inside_addr = _serve()
    try:
        result = runner.run_tool(_write_tool(_script(inside_addr)), [], timeout=30)
        assert result["exit_code"] == 0, result["stderr"][:400]
        assert result.get("connections") is None
    finally:
        inside.shutdown()


def test_within_asks_the_same_question_in_scope_asks():
    """One table, both readings, the same answer for the same host.

    `_within` decides whether a wanted entry is inside a ceiling; `_in_scope` decides
    whether a connection to a host is allowed. They must never disagree about the same
    host, or a declaration could pass a check a connection would fail. Both directions
    are in the table so the two cannot drift apart again without this failing.
    """
    ceiling = ["exact.test", "192.0.2.0/24"]
    cases = [
        ("exact.test", True),
        ("other.test", False),
        ("192.0.2.5", True),
        ("198.51.100.5", False),
    ]
    for host, expected in cases:
        assert net_guard._in_scope(host, None, ceiling) is expected, host
        assert net_guard._within([host], ceiling) is expected, host


def test_within_refuses_what_it_cannot_read():
    assert net_guard._within(["not a host!!"], ["exact.test"]) is False
    assert net_guard._within([""], ["exact.test"]) is False


def test_within_compares_networks_by_containment():
    assert net_guard._within(["192.0.2.0/24"], ["192.0.2.0/16"]) is True
    assert net_guard._within(["198.51.100.0/24"], ["192.0.2.0/16"]) is False


def test_within_and_in_scope_read_the_same_wildcard():
    """The gap this used to pin, closed and still pinned.

    `_in_scope` had no wildcard rule while `engine.scope.matches` did, so a ceiling built
    from a program's own assets refused every subdomain of a zone the program covered.
    Both now read `engine.hostmatch`, so the two assertions moved together - which is what
    the old test promised when it said the day the guard learned wildcards both would
    flip.
    """
    ceiling = ["*.wild.test"]
    assert net_guard._in_scope("deep.wild.test", None, ceiling) is True
    assert net_guard._within(["deep.wild.test"], ceiling) is True
    # The apex is still not covered, by either reading.
    assert net_guard._in_scope("wild.test", None, ceiling) is False
    assert net_guard._within(["wild.test"], ceiling) is False
