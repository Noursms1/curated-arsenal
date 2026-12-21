"""Classify an explicit host list, one root request each, paced and resumable.

The inventory stage needs the same thing for every program: hosts taken from the
program's own scope, a resolution for each, and one root request for the ones that
resolve, with the non-answering hosts recorded as the different things they are.
Pacing is a required argument rather than a constant, because the estate-wide rate
is the number a target measures.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "scripts"))

import passive_enum  # noqa: E402

CONTAINMENT = (
    "contained: scripts/inventory_scan.py refuses every target that is not this machine until the shared guard lands. "
    "The reason is recorded in cases/grab-inventory.json field inventory_script_defects: this script records no headers "
    "built for sending, it has no named allowlist for discovery sources, and it does not run under the runner, which is "
    "how the unidentified traffic happened. The guard provides scope, header, rate and record; this script does not "
    "grow its own."
)

# Literal loopback only. The guard refuses a local or internal address reached by name -
# "localhost" included - because scope over a name was being read as authorization to reach
# whatever the name resolved to. This containment says the same thing, so a caller who wants
# this machine names it as an address.
LOCAL_HOSTS = {"127.0.0.1", "::1", "0.0.0.0"}


def _refuse_remote(hosts):
    """Refuse, before any name is resolved or any connection opened, anything that is not this machine."""
    remote = [host for host in hosts if host not in LOCAL_HOSTS]
    if remote:
        raise SystemExit("%s\nrefused %d target(s) that are not this machine; the first is %s"
                         % (CONTAINMENT, len(remote), remote[0]))


def _write(path, rows, hosts, per_minute, sent, stopped=False, previous_sent=0):
    payload = {
        "generator": "scripts/inventory_scan.py",
        "hosts_in_list": len(hosts),
        "classified": len(rows),
        "requests_sent": previous_sent + sent,
        "per_minute": per_minute,
        "implied_window_minutes": round(len(hosts) / float(per_minute), 1),
        "stopped": stopped,
        "counts": dict(sorted(collections.Counter(row["classification"] for row in rows).items())),
        "rows": rows,
    }
    json.dump(payload, open(path, "w"), indent=1)
    open(path, "a").write("\n")


def run(hosts, per_minute, start=0, count=None, out=None, timeout=15):
    interval = 60.0 / per_minute
    rows = []
    previous_sent = 0
    if out and os.path.exists(out):
        existing = json.load(open(out))
        rows = existing.get("rows") or []
        previous_sent = existing.get("requests_sent") or 0
    done = {row["host"] for row in rows}
    todo = [h for h in hosts if h not in done]
    window = todo[start:start + count] if count else todo[start:]
    sent = 0
    for host in window:
        row = {"host": host}
        addresses, error = passive_enum.resolve(host)
        row["addresses"] = addresses
        if error:
            row["dns_error"] = error
        if not addresses:
            row["classification"] = "no_dns"
            row["why"] = "no address for the name; nothing was sent to it"
            rows.append(row)
            if out:
                _write(out, rows, hosts, per_minute, sent, previous_sent=previous_sent)
            continue
        res = passive_enum.root_request("https://%s/" % host, timeout=timeout)
        sent += 1
        if res.get("status") is None and "CERTIFICATE" in str(res.get("error", "")).upper():
            res = passive_enum.root_request("http://%s/" % host, timeout=timeout)
            sent += 1
            row["note"] = "https failed at the certificate, so the root was asked once over http"
        label, why, title, location = passive_enum.classify(host, res)
        row.update({"status": res.get("status"), "server": (res.get("headers") or {}).get("server"),
                    "location": location, "title": title, "classification": label, "why": why})
        if res.get("error"):
            row["error"] = res["error"][:200]
        rows.append(row)
        if out:
            _write(out, rows, hosts, per_minute, sent, previous_sent=previous_sent)
        if label == "rate limited":
            return {"rows": rows, "sent": sent, "stopped": "the host answered with a rate limit; the run stopped"}
        time.sleep(interval)
    return {"rows": rows, "sent": sent, "stopped": None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hosts", required=True)
    parser.add_argument("--per-minute", type=float, required=True)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--count", type=int)
    parser.add_argument("--out", required=True)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)
    hosts = [line.strip() for line in open(args.hosts) if line.strip()]
    _refuse_remote(hosts)
    print("hosts: %d, at %.1f/min the implied window is %.1f minutes"
          % (len(hosts), args.per_minute, len(hosts) / args.per_minute))
    result = run(hosts, args.per_minute, args.start, args.count, args.out, args.timeout)
    print("classified: %d, requests: %d%s" % (len(result["rows"]), result["sent"],
          "" if not result["stopped"] else " (stopped: %s)" % result["stopped"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
