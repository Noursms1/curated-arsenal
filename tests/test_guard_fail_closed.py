"""A guard that cannot install leaves the child without a network, not without a limit.

The mechanism's job is to fail closed. So the failure it has to survive is its own
absence: if the engine directory is not importable, the bootstrap cannot install
the guard, and the old behaviour was a warning on stderr and a child with no
control at all. The child now gets a deny-all instead: every socket call raises
with the reason named, the run continues, and a tool that never opens a socket
keeps working.
"""

import os
import subprocess
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import program_headers  # noqa: E402

PROBE = textwrap.dedent(
    """
    import http.client
    import socket
    import sys

    print("ran")

    def attempt(label, call):
        try:
            call()
        except OSError as exc:
            print("%s refused: %s" % (label, exc))
        else:
            print("%s ALLOWED" % label)

    attempt("create_connection", lambda: socket.create_connection(("127.0.0.1", 9), timeout=1))
    attempt("getaddrinfo", lambda: socket.getaddrinfo("example.test", 443))
    attempt("http", lambda: http.client.HTTPConnection("example.test", 80, timeout=1).request(
        "GET", "/"))
    attempt("raw-socket", lambda: socket.socket().connect(("127.0.0.1", 9)))
    print("finished")
    """
)


def _run_probe(tmp_path, scope='["in-scope.test"]', pythonpath=None):
    bootstrap = tmp_path / "bootstrap"
    bootstrap.mkdir()
    (bootstrap / "sitecustomize.py").write_text(program_headers.SITECUSTOMIZE_SOURCE,
                                               encoding="utf-8")
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        # The engine directory is deliberately absent: this is the failure the
        # deny-all exists for.
        "PYTHONPATH": pythonpath or str(bootstrap),
        "ARSENAL_SCOPE_HOSTS": scope,
        "ARSENAL_SCOPE_LIST": "the program's scope",
    }
    return subprocess.run([sys.executable, "-c", PROBE], capture_output=True, text=True,
                          env=env, timeout=60)


def test_a_child_whose_guard_cannot_import_refuses_every_socket_and_still_runs(tmp_path):
    done = _run_probe(tmp_path)
    assert done.returncode == 0, done.stderr[-600:]
    assert "ran" in done.stdout and "finished" in done.stdout
    for label in ("create_connection", "getaddrinfo", "http", "raw-socket"):
        assert "%s refused" % label in done.stdout, (label, done.stdout)
        assert "%s ALLOWED" % label not in done.stdout
    # The sentence an operator sees, in the child's own words.
    assert "this run's network guard could not be installed" in done.stdout
    assert "every connection is refused and no request was made" in done.stdout
    assert "arsenal: the scope guard could not install" in done.stderr
    assert "every connection is refused and the run continues without network" in done.stderr


def test_a_child_with_no_scope_is_not_touched_by_the_deny_all(tmp_path):
    """No scope is the in-process case: nothing is installed and nothing is denied."""
    done = _run_probe(tmp_path, scope="")
    assert done.returncode == 0, done.stderr[-600:]
    assert "ran" in done.stdout
    assert "could not be installed" not in done.stdout
    # A child with no scope reaches the network as it always did; the guard is
    # installed only for a run that was given one.
    assert "create_connection ALLOWED" in done.stdout or "refused" in done.stdout
