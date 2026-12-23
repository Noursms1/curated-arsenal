#!/usr/bin/env python3
"""When will this run's artifact be deleted?

GitHub keeps a run's artifacts for the retention period the repository sets, and
that number is an API field, not a constant: `days` at
`/repos/{owner}/{repo}/actions/permissions/artifact-and-log-retention`. The run's own
`created_at` is the other half, so the date is computed from the two rather than from
a default nobody checked.

Prints the date on stdout, or nothing when either value is unavailable - and the
caller records "unknown" rather than a guessed default. Exit 0 either way: not
knowing when the artifact expires is not a failed run, it is a fact the record
states.
"""
from __future__ import annotations

import datetime
import json
import os
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"


def _get(url, token):
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer %s" % token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))


def expiry(repo, run_id, token):
    """The date the artifact expires, or None with the reason printed to stderr."""
    if not (repo and run_id and token):
        print("unknown: repo, run id or token missing", file=sys.stderr)
        return None
    try:
        retention = _get("%s/repos/%s/actions/permissions/artifact-and-log-retention"
                         % (API, repo), token)
        days = retention.get("days")
    except (urllib.error.URLError, ValueError, OSError) as exc:
        print("unknown: the retention setting could not be read: %s" % exc, file=sys.stderr)
        return None
    if not isinstance(days, int) or days <= 0:
        print("unknown: the retention setting carries no day count", file=sys.stderr)
        return None
    try:
        run = _get("%s/repos/%s/actions/runs/%s" % (API, repo, run_id), token)
        created = run.get("created_at") or run.get("run_started_at")
        start = datetime.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
    except (urllib.error.URLError, ValueError, OSError, TypeError) as exc:
        print("unknown: the run's creation time could not be read: %s" % exc, file=sys.stderr)
        return None
    return (start + datetime.timedelta(days=days)).strftime("%Y-%m-%d")


def main(argv=None):
    date = expiry(os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_RUN_ID"),
                  os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    if date:
        print(date)
    return 0


if __name__ == "__main__":
    sys.exit(main())
