# -*- coding: utf-8 -*-
"""The passive inventory as a child process, so the guard covers every request.

The inventory makes one request per host it allowed, and the guard is a
`sitecustomize` module the runner writes into a child's sandbox - a call made in
the application's own process is never covered by it. So the run happens here,
with the same shape the recon chain's child uses: one job on stdin, one report
on stdout, nothing about the job in argv or in an error line.

The AWS ranges travel in the job rather than being fetched here: the child's
guard holds the program's scope, and ip-ranges.amazonaws.com is not the
program's host, so a fetch from inside this process would be refused - correctly.
The parent reads them before the child starts, and a job without them is refused
here rather than run with one of the policy's exclusions unevaluated.

The declared handle travels in the job; the deployment's handle does not. A job
that carried it could plant the value the comparison is supposed to read from the
environment, and the check would agree with whoever wrote the job. So this module
passes the declaration through and nothing else: engine.inventory reads
ARSENAL_HACKERONE_HANDLE from this process's own environment.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Dict

from . import inventory


def run_job(job: Dict[str, Any]) -> Dict[str, Any]:
    """Run the inventory for one job. Pure: no reading, no writing, no printing."""
    if not job.get("aws_prefixes"):
        return {
            "inventory_version": 1,
            "target": job.get("target"),
            "program": job.get("program"),
            "steps": {},
            "rows": [],
            "requests_sent": 0,
            "stopped": (
                "the AWS IP ranges were not in the job, so no host could be checked against the "
                "AWS IP space and no request was made"),
            "refused_before_start": "aws_ranges_absent",
        }
    return inventory.run(
        target=str(job.get("target") or ""),
        program=job.get("program"),
        profile=job.get("profile"),
        headers=job.get("headers") or {},
        declared_handle=job.get("declared_handle"),
        max_hosts=int(job.get("max_hosts") or 20),
        timeout=float(job.get("timeout") or 12),
        aws_prefixes=job.get("aws_prefixes"),
    )


def main() -> int:
    line = sys.stdin.readline()
    try:
        job = json.loads(line or "{}")
    except ValueError:
        sys.stderr.write("the job was not JSON; nothing ran\n")
        return 2
    try:
        report = run_job(job)
    except Exception as exc:  # noqa: BLE001 - one line, no values from the job
        sys.stderr.write("inventory failed: %s\n" % type(exc).__name__)
        return 1
    sys.stdout.write(json.dumps(report, sort_keys=True))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
