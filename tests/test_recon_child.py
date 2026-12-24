"""The recon child: the job arrives on stdin, the report leaves on stdout.

Three properties are held here, and each one is a thing that would be easy to
lose in a refactor:

- the job - which carries the researcher's session material and the run's
  headers - is never in argv, so it is not in `ps` for the life of the run;
- nothing this process writes can be reconstructed into a session: no echo of
  the job, no parse error that quotes it, no exception message that carries a
  value;
- the chain runs at all, and its report is the same shape the in-process call
  returned.
"""

import io
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import recon_child  # noqa: E402

SESSION = {"cookie": "session-cookie-value-0123456789", "header": "Bearer secret-token"}


def _job(**over):
    job = {"target": "example.test", "program": "example", "asset_types": [],
           "tools": [], "max_hosts": 1, "timeout": 1, "include_endpoints": False,
           "max_route_checks": 0, "session": SESSION}
    job.update(over)
    return job


def test_run_job_passes_the_session_and_headers_through():
    seen = {}

    def fake_run(target, **kwargs):
        seen["target"] = target
        seen.update(kwargs)
        return {"apex": target, "steps": {"subdomains": {"state": "nothing"}}}

    real = recon_child.recon.run
    recon_child.recon.run = fake_run
    try:
        report = recon_child.run_job(_job(headers={"X-Test": "1"}))
    finally:
        recon_child.recon.run = real
    assert report["apex"] == "example.test"
    assert seen["session"] == SESSION
    assert seen["headers"] == {"X-Test": "1"}
    assert seen["max_hosts"] == 1


def test_the_session_never_reaches_stdout_or_stderr():
    """The property the whole child exists for: a log cannot hold the session."""
    stdin = json.dumps(_job())
    proc = subprocess.run(
        [sys.executable, "-m", "engine.recon_child"],
        input=stdin, capture_output=True, text=True, cwd=ROOT, timeout=120,
    )
    assert "session-cookie-value" not in proc.stdout
    assert "session-cookie-value" not in proc.stderr
    assert "Bearer secret-token" not in proc.stdout
    assert "Bearer secret-token" not in proc.stderr


def test_a_malformed_job_is_refused_without_quoting_it():
    proc = subprocess.run(
        [sys.executable, "-m", "engine.recon_child"],
        input='{"target": "example.test", "session": {"cookie": "session-cookie-value"',
        capture_output=True, text=True, cwd=ROOT, timeout=60,
    )
    assert proc.returncode == 2
    assert "not JSON" in proc.stderr
    assert "session-cookie-value" not in proc.stderr


def test_the_job_is_not_in_argv():
    """A job passed as an argument would be visible in ps to every process."""
    source = io.open(os.path.join(ROOT, "engine", "recon_child.py"), encoding="utf-8").read()
    assert "sys.argv" not in source, (
        "the child reads its job from argv, which puts the session in ps")
