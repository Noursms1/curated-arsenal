"""The recon chain as a child process, so one guard covers every route.

The chain's first step used to run inside the application's own process: the
workflow endpoint called `recon.run` directly. The scope guard is a
`sitecustomize` module the runner writes into a child's sandbox, so a call made
in the app's process was never covered by it - the largest remaining hole in
egress control, and not closable by patching sockets in the app.

This module is the child. It reads one job as JSON on **stdin** and writes the
chain's report as JSON on **stdout**. Nothing about the job is passed in argv:
the job carries the researcher's session material and the run's headers, and an
argv entry is visible to every process on the box for the life of the run
(`ps`, `/proc/<pid>/cmdline`). Env would be less public and still readable from
`/proc/<pid>/environ` by the same user, so stdin is the only channel that keeps
the session out of both.

The same rule applies to everything this process writes: it never echoes its
input, never prints the job, and never puts a session value into an error. A
traceback is written to stderr by the interpreter itself and contains no values
from this module's locals; a failure is reported as one line naming the
exception type only, because a log a reader can reconstruct a session from is a
second copy of the credential.

The job is the **first line** on stdin, not all of stdin: the pipe stays open
behind it, and every line after it is the parent's answer to a declaration the
chain made before a request (engine.duplex, engine.recon_declare). A job piped
with no pipe behind it is still read as one line and the chain then runs with
its declarations unanswered - which is a refusal, not a grant, so a child
started without a parent to answer it sends nothing to a host it discovered.

Usage (from the runner, with the guard installed in this child):
    python3 -m engine.recon_child < job.json > report.json
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional

from . import duplex, net_guard, recon, recon_declare


def run_job(job: Dict[str, Any], fetcher: Optional[Any] = None) -> Dict[str, Any]:
    """Run the chain for one job. Pure: no reading, no writing, no printing."""
    return recon.run(
        job["target"],
        program=job.get("program"),
        asset_types=job.get("asset_types") or [],
        tools=job.get("tools") or [],
        max_hosts=int(job.get("max_hosts") or recon.DEFAULT_MAX_HOSTS),
        timeout=float(job.get("timeout") or 12),
        include_endpoints=bool(job.get("include_endpoints", True)),
        max_route_checks=int(job.get("max_route_checks") or recon.DEFAULT_ROUTE_CHECKS),
        policy=job.get("policy"),
        profile=job.get("profile"),
        allow_attested=bool(job.get("allow_attested", False)),
        session=job.get("session"),
        headers=job.get("headers"),
        fetcher=fetcher,
    )


def scope_to_target(target: str) -> None:
    """Start the guard at the run's own target and nothing else.

    The target is the host the gate authorised before this child existed. Every
    other host - the discovered ones - is added only by an allowed declaration,
    so the guard begins with the one host this run was pointed at.
    """
    host = recon.host_of(target or "")
    if not host:
        return
    try:
        net_guard.clear_scope()
        net_guard.set_scope([host])
    except net_guard.ScopeWidened:
        # The child was installed with a ceiling that does not hold its own target:
        # the guard refuses every connection. That is safe and it must not be quiet -
        # a run that refuses everything reads like a chain that found nothing, so the
        # disagreement is named on stderr where the run's own report can carry it.
        net_guard.clear_scope()
        sys.stderr.write(
            "recon_child: guard_scope_disagrees_with_target - the installed scope does "
            "not include %s, so every connection in this run is refused\n" % host)


def main(argv=None) -> int:
    raw = sys.stdin.readline()
    if not raw.strip():
        sys.stderr.write("recon_child: no job on stdin\n")
        return 2
    try:
        job = json.loads(raw)
    except ValueError:
        # The parse error's own message quotes the input, which may carry the
        # session, so it is not repeated here.
        sys.stderr.write("recon_child: the job on stdin is not JSON\n")
        return 2
    declarer = duplex.Declarer(sys.stdout, sys.stdin)
    fetcher = recon_declare.DeclaringFetch(declarer)
    scope_to_target(job.get("target") or "")
    try:
        report = run_job(job, fetcher=fetcher)
    except Exception as exc:  # noqa: BLE001 - the type is the report, not the value
        sys.stderr.write("recon_child: the chain raised %s\n" % type(exc).__name__)
        return 3
    # What the exchange cost, measured by the party that waited for each answer,
    # and which hosts this run was told it may use. Both belong with the report:
    # a run whose page was refused for a reason is readable without a log.
    report["declarations"] = declarer.summary()
    report["declaration_ledger"] = fetcher.ledger()
    json.dump(report, sys.stdout)
    sys.stdout.write("\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
