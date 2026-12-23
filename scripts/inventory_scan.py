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
    "contained: scripts/inventory_scan.py still refuses every target that is not this machine, and that refusal is now "
    "the only part of the containment left standing. The defects are recorded in cases/grab-inventory.json field "
    "inventory_script_defects: this script recorded no headers built for sending, it has no named allowlist for "
    "discovery sources, and it did not run under the runner, which is how the unidentified traffic happened. Two of the "
    "three are fixed here rather than grown locally: the script installs engine.net_guard with this run's scope and "
    "engine.program_headers with the program's headers before the first request, and every row carries the headers "
    "that were built for sending. Lifting the local-only refusal is the owner's decision, not this script's."
)

# Literal loopback only. The guard refuses a local or internal address reached by name -
# "localhost" included - because scope over a name was being read as authorization to reach
# whatever the name resolved to. This containment says the same thing, so a caller who wants
# this machine names it as an address.
LOCAL_HOSTS = {"127.0.0.1", "::1", "0.0.0.0"}

DEFAULT_SCHEME = "https"


def _target_parts(entry):
    """A target as (host[:port], scheme or None). The scheme never reaches the guard."""
    text = str(entry).strip()
    scheme = None
    if "://" in text:
        scheme, text = text.split("://", 1)
        scheme = scheme.lower()
    return text, scheme


def _address(entry):
    """The bare host, with any port and scheme taken off, for the local-only check."""
    host = _target_parts(entry)[0]
    if host.startswith("[") and "]" in host:
        return host[1:host.index("]")]
    return host.split(":")[0]


def _refuse_remote(hosts):
    """Refuse, before any name is resolved or any connection opened, anything that is not this machine."""
    remote = [host for host in hosts if _address(host) not in LOCAL_HOSTS]
    if remote:
        raise SystemExit("%s\nrefused %d target(s) that are not this machine; the first is %s"
                         % (CONTAINMENT, len(remote), remote[0]))


def _install_guard(targets, program=None, handle=None):
    """Put this script under the same scope and the same headers as the runner.

    Returns the headers that were built for sending, as a record may carry them. A program
    with no profile, or a header block that cannot be formed, stops the run: sending
    unidentified traffic is the defect this closes, so it is not a warning here.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    from engine import net_guard, program_headers, program_profiles

    if not program:
        raise SystemExit(
            "refused: no program named, so no identification header could be built. Every request this script "
            "sends has to carry one; pass --program.")
    profile = program_profiles.get_profile(program)
    if not profile and program_profiles.identification_record(program) is None:
        raise SystemExit("refused: no profile for program %r, so the run would carry no identification header" % program)
    block = program_profiles.required_headers(profile, handle=handle, program=program)
    if block["problems"]:
        raise SystemExit("refused: " + "; ".join(block["problems"]))
    program_headers.install(block["headers"])
    net_guard.install(targets)
    net_guard.set_scope(targets)
    return program_headers.record_safe(block["headers"])


def _write(path, rows, hosts, per_minute, sent, stopped=False, previous_sent=0, built=None, program=None):
    payload = {
        "program": program,
        "headers_built_for_sending": built or {},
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


def run(hosts, per_minute, start=0, count=None, out=None, timeout=15, program=None, handle=None,
        scheme=None, built=None):
    """Classify the list under the guard. `built` is passed back in when a caller already
    installed the guard, so the rows carry the same headers the request carried."""
    interval = 60.0 / per_minute
    if built is None:
        built = _install_guard([_target_parts(host)[0] for host in hosts], program=program, handle=handle)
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
        row = {"host": host, "headers_built_for_sending": built}
        addresses, error = passive_enum.resolve(_address(host))
        row["addresses"] = addresses
        if error:
            row["dns_error"] = error
        if not addresses:
            row["classification"] = "no_dns"
            row["why"] = "no address for the name; nothing was sent to it"
            row["http_request"] = "none sent"
            row["identification_header"] = (
                "not applicable: no HTTP request was sent, so there was no request for the header to travel on")
            rows.append(row)
            if out:
                _write(out, rows, hosts, per_minute, sent, previous_sent=previous_sent, built=built, program=program)
            continue
        chosen = _target_parts(host)[1] or scheme or DEFAULT_SCHEME
        res = passive_enum.root_request("%s://%s/" % (chosen, host), timeout=timeout)
        sent += 1
        row["http_request"] = "one root request"
        if res.get("status") is None and "CERTIFICATE" in str(res.get("error", "")).upper():
            res = passive_enum.root_request("http://%s/" % host, timeout=timeout)
            sent += 1
            row["http_request"] = "two: https, then http after the certificate failed"
            row["note"] = "https failed at the certificate, so the root was asked once over http"
        row["identification_header"] = "built for sending: %s" % ", ".join(
            "%s=%s" % (name, value) for name, value in sorted(built.items()))
        label, why, title, location = passive_enum.classify(host, res)
        row.update({"status": res.get("status"), "server": (res.get("headers") or {}).get("server"),
                    "location": location, "title": title, "classification": label, "why": why})
        if res.get("error"):
            row["error"] = res["error"][:200]
        rows.append(row)
        if out:
            _write(out, rows, hosts, per_minute, sent, previous_sent=previous_sent, built=built, program=program)
        if label == "rate limited":
            return {"rows": rows, "sent": sent, "stopped": "the host answered with a rate limit; the run stopped"}
        time.sleep(interval)
    return {"rows": rows, "sent": sent, "stopped": None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hosts", required=True)
    parser.add_argument("--program", required=True,
                        help="the program whose identification header every request carries")
    parser.add_argument("--handle", default=None)
    parser.add_argument("--scheme", default=DEFAULT_SCHEME, choices=("https", "http"),
                        help="https for a program run; http exists for the local proof against a loopback recorder")
    parser.add_argument("--per-minute", type=float, required=True)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--count", type=int)
    parser.add_argument("--out", required=True)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)
    hosts = [line.strip() for line in open(args.hosts, encoding="utf-8") if line.strip()]
    _refuse_remote(hosts)
    built = _install_guard([_target_parts(host)[0] for host in hosts], program=args.program, handle=args.handle)
    result = run(hosts, args.per_minute, start=args.start, count=args.count, out=args.out,
                 timeout=args.timeout, program=args.program, handle=args.handle, scheme=args.scheme, built=built)
    print("hosts: %d, at %.1f/min the implied window is %.1f minutes"
          % (len(hosts), args.per_minute, len(hosts) / args.per_minute))
    print("classified: %d, requests: %d%s" % (len(result["rows"]), result["sent"],
          "" if not result["stopped"] else " (stopped: %s)" % result["stopped"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
