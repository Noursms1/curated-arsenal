# -*- coding: utf-8 -*-
"""The headers a program requires: validated, installed, and on the wire."""
from __future__ import annotations

import http.server
import os
import threading

import pytest

from engine import net_guard, program_headers, runner


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802 - required by BaseHTTPRequestHandler
        _Recorder.seen.append(dict(self.headers))
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep the test output quiet
        return


@pytest.fixture
def local_server():
    _Recorder.seen = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _Recorder)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d/" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _write_tool(tmp_path, body):
    path = tmp_path / "tool.py"
    path.write_text(body, encoding="utf-8")
    return str(path)


def test_a_request_cannot_replace_its_own_credential_or_its_host():
    accepted, refused = program_headers.validate(
        {
            "X-Bug-Bounty": "Intigriti-nour",
            "Authorization": "Bearer nope",
            "Host": "elsewhere.example",
            "Content-Length": "1",
        }
    )
    assert accepted == {"X-Bug-Bounty": "Intigriti-nour"}
    assert sorted(refused) == ["Authorization", "Content-Length", "Host"]


def test_no_headers_means_no_patch():
    assert program_headers.install({}) is False
    assert program_headers.env_for({}) == {}


def test_the_required_header_and_user_agent_reach_the_wire_through_urllib(
    tmp_path, local_server
):
    # urllib sends its own User-Agent; the program's value replaces it, because
    # the program made it a condition of testing.
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(
        script,
        [],
        timeout=30,
        program_headers={
            "User-Agent": "Mozilla/5.0 Intigriti-Researcher/nour",
            "X-Bug-Bounty": "Intigriti-nour",
        },
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen
    seen = _Recorder.seen[-1]
    assert seen.get("X-Bug-Bounty") == "Intigriti-nour"
    assert seen.get("User-Agent") == "Mozilla/5.0 Intigriti-Researcher/nour"
    # Exactly one of each, not the tool's value beside the program's.
    assert sum(1 for name in seen if name.lower() == "user-agent") == 1


def test_the_required_header_reaches_the_wire_through_requests(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import requests\n"
        "requests.get(%r, timeout=5)\n" % local_server,
    )
    result = runner.run_tool(
        script, [], timeout=30, program_headers={"X-Bug-Bounty": "Intigriti-nour"}
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen[-1].get("X-Bug-Bounty") == "Intigriti-nour"


def test_a_header_goes_only_to_a_host_in_the_runs_scope(tmp_path, local_server):
    """The allowlist permits a discovery source; it does not identify it.

    A run that reached crt.sh carried the program header with it, because the
    patch attached it to every request the process made. The destination is now
    part of the decision, and this is the wire proving it.
    """
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "from engine import program_headers\n"
        "program_headers.install({'X-Bug-Bounty': 'Intigriti-nour'},\n"
        "                        scope_entries=['grab.example'])\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(script, [], timeout=30)
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen
    assert "X-Bug-Bounty" not in _Recorder.seen[-1]


def test_the_same_header_still_reaches_a_host_that_is_in_scope(tmp_path, local_server):
    """The gate must not be a way to send no header anywhere."""
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(
        script,
        [],
        timeout=30,
        program_headers={"X-Bug-Bounty": "Intigriti-nour"},
        scope_list_name=net_guard.TARGET_LIST, scope_hosts=["127.0.0.1"],
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen[-1].get("X-Bug-Bounty") == "Intigriti-nour"


def test_the_destination_rule_is_asked_about_the_destination():
    assert program_headers.sends_to("grab.example", 443, ["grab.example"]) is True
    assert program_headers.sends_to("crt.sh", 443, ["grab.example"]) is False
    # The same rule the scope guard applies to the connection: an entry is a
    # host, not a suffix, so a name that merely ends like one is not in scope.
    assert program_headers.sends_to("logs.grab.example", 443, ["grab.example"]) is False
    assert program_headers.sends_to("grab.example.evil", 443, ["grab.example"]) is False
    # No scope in the process: the hand-run script case, which sends as before.
    assert program_headers.sends_to("crt.sh", 443, []) is True


def test_no_header_without_a_program_requirement(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(script, [], timeout=30)
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert "X-Bug-Bounty" not in _Recorder.seen[-1]


def test_both_kinds_of_header_are_installed_from_one_bootstrap(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(
        script,
        [],
        timeout=30,
        hackerone_handle="nour-h1",
        program_headers={"X-Bug-Bounty": "Intigriti-nour"},
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    seen = _Recorder.seen[-1]
    assert seen.get("HackerOne") == "nour-h1"
    assert seen.get("X-Bug-Bounty") == "Intigriti-nour"


def test_the_bootstrap_carries_the_headers_and_nothing_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("ARSENAL_API_KEY", "server-secret-value-0123456789")
    env = runner.prepare_header_bootstrap(
        str(tmp_path), None, program_headers={"X-Bug-Bounty": "Intigriti-nour"}
    )
    assert env[program_headers.HEADERS_ENV] == '{"X-Bug-Bounty": "Intigriti-nour"}'
    assert "PYTHONPATH" in env
    assert "ARSENAL_HACKERONE_HANDLE" not in env
    assert os.path.exists(os.path.join(str(tmp_path), "sitecustomize.py"))
    child = runner.build_env(str(tmp_path), env)
    assert "ARSENAL_API_KEY" not in child
    assert all("server-secret" not in value for value in child.values())


def test_a_script_outside_the_runner_can_install_a_programs_headers(monkeypatch):
    """The bootstrap only reaches a child the runner started.

    A script run by hand gets nothing, and that is how traffic went out with no
    program header at all. The requirement has to be reachable by one call.
    """
    from engine import program_profiles

    monkeypatch.setattr(program_profiles, "get_profile", lambda program: {
        "program": program,
        "required_headers": {"headers": {"X-Bug-Bounty": "HackerOne-<username>"},
                             "problems": []},
    })
    captured = {}
    monkeypatch.setattr(program_headers, "install",
                        lambda headers: captured.update(headers) or True)
    assert program_headers.install_for_program("grab", handle="nour-h1") is True
    assert captured == {"X-Bug-Bounty": "HackerOne-nour-h1"}


def test_a_script_stops_rather_than_send_a_placeholder(monkeypatch):
    from engine import program_profiles

    monkeypatch.setattr(program_profiles, "get_profile", lambda program: {
        "program": program,
        "required_headers": {"headers": {"X-Bug-Bounty": "HackerOne-<username>"},
                             "problems": []},
    })
    monkeypatch.setattr(program_headers, "install", lambda headers: True)
    with pytest.raises(ValueError) as failure:
        program_headers.install_for_program("grab")
    assert "X-Bug-Bounty" in str(failure.value)


def test_the_record_keeps_an_identifying_value_and_never_a_credential():
    """A digest of a secret is the secret: a short value is tried offline."""
    recorded = program_headers.record_safe({
        "X-Bug-Bounty": "HackerOne-nour",
        "Cookie": "session=abc123",
        "X-Api-Key": "k-123",
    })
    assert recorded["X-Bug-Bounty"] == "HackerOne-nour"
    assert recorded["Cookie"] == "present"
    assert recorded["X-Api-Key"] == "present"
    assert "abc123" not in str(recorded) and "k-123" not in str(recorded)
    assert "sha256" not in str(recorded)


def test_a_credential_recorded_as_its_value_is_rejected():
    """The control for the record test: the wrong record has to fail a check.

    Without this, "present" is only the shape the current code happens to
    produce, and a change that started writing the cookie's value would pass a
    test that only asserts the current output.
    """
    assert program_headers.record_is_safe(
        program_headers.record_safe({"X-Bug-Bounty": "HackerOne-nour", "Cookie": "sid=1"})) == []
    leaked = {"X-Bug-Bounty": "HackerOne-nour", "Cookie": "sid=1"}
    problems = program_headers.record_is_safe(leaked)
    assert problems and "Cookie" in problems[0]
    # And a digest is not an acceptable substitute: it is the secret, hashed.
    assert program_headers.record_is_safe({"Cookie": "sha256:abcdef0123456789"})


def test_install_is_idempotent():
    import http.client

    connection = http.client.HTTPConnection
    names = ("request", "putrequest", "putheader", "endheaders")
    originals = {name: getattr(connection, name) for name in names}
    try:
        assert program_headers.install({"X-Bug-Bounty": "Intigriti-nour"}) is True
        patched = connection.request
        assert program_headers.install({"X-Other": "yes"}) is True
        assert connection.request is patched
    finally:
        for name, original in originals.items():
            setattr(connection, name, original)


# ------------------------------------------------- the run's own bootstrap
# sitecustomize.py is imported by name, so the file a child reads has to belong
# to that run alone. One shared file in the sandbox meant every run rewrote it:
# a child that started after another program's run had rewritten it imported the
# other run's bootstrap and sent none of its own required headers, and a rewrite
# caught in progress left a file the child could not import at all.

def test_each_run_writes_its_bootstrap_into_a_directory_of_its_own(tmp_path, monkeypatch):
    directories = []
    environments = []
    real_prepare = runner.prepare_header_bootstrap
    real_run = runner.subprocess.run

    def capture_prepare(directory, handle, **kwargs):
        directories.append(directory)
        return real_prepare(directory, handle, **kwargs)

    def capture_run(command, **kwargs):
        environments.append(kwargs["env"])
        return real_run(command, **kwargs)

    monkeypatch.setattr(runner, "prepare_header_bootstrap", capture_prepare)
    monkeypatch.setattr(runner.subprocess, "run", capture_run)

    tool = _write_tool(tmp_path, "print('ok')\n")
    for _ in range(2):
        result = runner.run_tool(tool, [], timeout=30, hackerone_handle="nour-h1")
        assert result["exit_code"] == 0, result["stderr"][:400]

    sandbox = runner.work_dir()
    assert len(directories) == 2
    assert directories[0] != directories[1]
    # Inside the sandbox, so ARSENAL_WORK_DIR still decides where runs work...
    assert all(os.path.dirname(path) == sandbox for path in directories)
    # ...but the sandbox itself is not on the import path, so a sitecustomize.py
    # left there by anything else is never imported by this run's child.
    for env, directory in zip(environments, directories):
        assert env["PYTHONPATH"].split(os.pathsep)[0] == directory
        assert sandbox not in env["PYTHONPATH"].split(os.pathsep)
    assert not os.path.exists(os.path.join(sandbox, "sitecustomize.py"))
    # The directory is this run's alone, and it does not outlive the run.
    assert all(not os.path.exists(path) for path in directories)


def test_a_run_that_starts_inside_another_runs_window_keeps_its_own_headers(
        tmp_path, local_server, monkeypatch):
    """The wrong-variant case: another program's run lands between this run's
    bootstrap write and this run's child starting."""
    tool = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    real_run = runner.subprocess.run
    state = {"raced": False}

    def racing(command, **kwargs):
        if not state["raced"]:
            state["raced"] = True
            # A handle-only run for another program, complete, before this run's
            # child has started.
            other = runner.run_tool(tool, [], timeout=30, hackerone_handle="nour-h1")
            assert other["exit_code"] == 0, other["stderr"][:400]
        return real_run(command, **kwargs)

    monkeypatch.setattr(runner.subprocess, "run", racing)
    result = runner.run_tool(
        tool,
        [],
        timeout=30,
        hackerone_handle="nour-h1",
        program_headers={"X-Bug-Bounty": "Intigriti-nour"},
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    seen = _Recorder.seen[-1]
    assert seen.get("HackerOne") == "nour-h1"
    assert seen.get("X-Bug-Bounty") == "Intigriti-nour"


def test_a_half_written_bootstrap_left_in_the_sandbox_is_never_imported(
        tmp_path, local_server):
    """The truncated-file case: a broken sitecustomize.py in the shared dir."""
    sandbox = runner.work_dir()
    os.makedirs(sandbox, exist_ok=True)
    with open(os.path.join(sandbox, "sitecustomize.py"), "w", encoding="utf-8") as stream:
        stream.write(
            'import os\n'
            '_headers = os.environ.get("ARSENAL_PROGRAM_HEADERS", "").strip()\n'
            "if _head"
        )
    tool = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(
        tool,
        [],
        timeout=30,
        hackerone_handle="nour-h1",
        program_headers={"X-Bug-Bounty": "Intigriti-nour"},
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert "Error in sitecustomize" not in result["stderr"]
    assert _Recorder.seen[-1].get("X-Bug-Bounty") == "Intigriti-nour"
