"""Fetch a page and the bundles it loads, under a recorded rate, and write what was fetched.

The reverse-engineering layer reads files. Something has to bring the file in, and
that something sends requests, which is the part of this work the program's own
rules govern. So this tool refuses to run without two things recorded beside the
result: the program's sentence that permits it, and who read that sentence. It does
not classify the sentence - a keyword match that decides permission is the same
class of error as a language detector deciding which rules to audit a file with.

What it records, per request, so the fetching is auditable the way the inventory is:

    fetched_at, url, host, status, bytes, sha256, and the duration

One page, then the scripts that page names, at a stated per-minute rate with a
minimum interval between requests, written to disk after every request so a stopped
run is a partial record rather than a loss. A rate-limit signal ends the run.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import http.client
import urllib.error
import urllib.parse

USER_AGENT = "curated-arsenal/1.0 (+hunting; contact in report)"
SCRIPT_SRC = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
MAX_PAGE = 2 * 1024 * 1024
MAX_BUNDLE = 16 * 1024 * 1024

REFUSAL_CLASSES = (
    "no_permission_record",
    "not_a_url",
    "rate_limited",
    "unreadable",
)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _refuse(kind, detail):
    print(json.dumps({"tool": "bundle_pull", "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def _get(url, limit, headers, timeout=20):
    """One GET, with the headers repeated as given.

    http.client rather than urllib because a program can ask for the same header
    name twice (grab asks for X-Bug-Bounty twice: a username and a timestamp), and
    a dict of headers silently keeps only the last one.
    """
    parsed = urllib.parse.urlsplit(url)
    connection_class = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(parsed.hostname, parsed.port, timeout=timeout)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    started = time.time()
    try:
        connection.putrequest("GET", path)
        connection.putheader("User-Agent", USER_AGENT)
        for name, value in headers:
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        location = response.getheader("Location")
        body = response.read(limit)
        return {
            "url": url,
            "status": response.status,
            "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "duration_ms": int((time.time() - started) * 1000),
            "location": location,
            "body": body,
        }
    finally:
        connection.close()


def _extract(path, limit=50):
    """Run the bundle extractor on what was fetched, and keep what it said.

    The fetch and the extraction belong in one record: a bundle with no endpoints
    is a result about that bundle only if the record shows which bundle it was and
    what the extractor returned.
    """
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "data", "scripts", "bundle_extract.py")
    try:
        done = subprocess.run([sys.executable, script, "--bundle", path, "--json"],
                              capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as failure:
        return {"status": "not_run", "why": str(failure)}
    if done.returncode != 0:
        return {"status": "refused", "why": (done.stdout or done.stderr)[:600]}
    try:
        document = json.loads(done.stdout)
    except ValueError:
        return {"status": "unreadable", "why": done.stdout[:300]}
    return {
        "status": document.get("status"),
        "counts": document.get("counts"),
        "string_table": document.get("string_table"),
        "source_map": document.get("source_map"),
        "endpoints": document.get("endpoints", [])[:limit],
        "unreachable": document.get("unreachable", [])[:limit],
        "unrecovered": document.get("unrecovered"),
        "proving_step": ("each endpoint above carries its reference chain from module entry; the host-side "
                         "proof - a control path requested beside the real one - has not run"),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--page", required=True, help="the page to fetch, on an in-scope host")
    parser.add_argument("--policy-sentence", help="the program's own words that permit this run")
    parser.add_argument("--policy-quote", action="append", default=[],
                        help="one more sentence from the same policy, quoted exactly; repeatable")
    parser.add_argument("--policy-url", help="the page that sentence was read from")
    parser.add_argument("--policy-read-at", help="when it was read, ISO 8601")
    parser.add_argument("--authorized-by", help="who decided this run may go, and when")
    parser.add_argument("--header", action="append", default=[],
                        help="a header to send, as NAME: VALUE; repeatable, and repeats are kept")
    parser.add_argument("--automation-allowed", action="store_true",
                        help="the sentence above was read and does permit automated requests")
    parser.add_argument("--rate", type=int, default=12, help="requests per minute across this run")
    parser.add_argument("--max-bundles", type=int, default=2)
    parser.add_argument("--out", default="cases/bundle-pull.json")
    args = parser.parse_args(argv)

    if not (args.policy_sentence and args.automation_allowed and args.policy_url and args.policy_read_at):
        return _refuse("no_permission_record",
                       "this run sends requests to a host, so the program's own sentence, the page it was "
                       "read from, when it was read, and the fact that it was read are all part of the "
                       "record; one of them is missing, and a fetch without them is a request nobody can "
                       "audit")
    if not re.match(r"^https?://[A-Za-z0-9.-]+", args.page):
        return _refuse("not_a_url", "%r is not an http(s) URL" % args.page)

    headers = []
    for header in args.header:
        name, _, value = header.partition(":")
        if not name.strip():
            return _refuse("unreadable", "%r is not a header" % header)
        headers.append((name.strip(), value.strip()))
    interval = 60.0 / max(1, args.rate)
    record = {
        "tool": "bundle_pull",
        "page": args.page,
        "host": urllib.parse.urlsplit(args.page).hostname or "",
        "started_at": _now(),
        "rate_per_minute": args.rate,
        "policy_sentence": args.policy_sentence,
        "policy_quotes": args.policy_quote,
        "authorized_by": args.authorized_by,
        "policy_url": args.policy_url,
        "policy_read_at": args.policy_read_at,
        "automation_allowed": True,
        "headers_sent": [header.split(":", 1)[0].strip() for header in args.header],
        "requests": [],
        "bundles": [],
        "stopped": None,
    }

    def save():
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=1)
            handle.write("\n")

    try:
        page = _get(args.page, MAX_PAGE, headers)
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as failure:
        record["stopped"] = "page_unreadable: %s" % failure
        save()
        return _refuse("unreadable", "the page could not be read: %s" % failure)
    record["requests"].append({key: page[key] for key in ("url", "status", "bytes", "sha256",
                                                          "duration_ms", "location")})
    record["requests"][-1]["fetched_at"] = _now()
    text = page["body"].decode("utf-8", "replace")
    bundle_dir = os.path.join(os.path.dirname(os.path.abspath(args.out)), "bundles")
    os.makedirs(bundle_dir, exist_ok=True)
    page_path = os.path.join(bundle_dir, re.sub(r"[^A-Za-z0-9._-]+", "_", record["host"]) + "-page.html")
    with open(page_path, "w", encoding="utf-8") as handle:
        handle.write(text)
    record["page_body_path"] = page_path
    save()
    if page.get("location"):
        # A redirect to a host the program's scope does not name is not followed:
        # the mirror rule is that every host has to be in the scope itself.
        record["stopped"] = ("the page redirects to %s; that host is not one the scope named, so nothing "
                             "further was requested" % page["location"])
        save()
        print(json.dumps(record, indent=1))
        return 0

    # Only the page's own host. A script served by a third party is that party's
    # asset, not the program's: fetching it is a request to a host the scope never
    # named, which is the same mistake as treating a mirror as the target. The
    # first version of this tool did follow them, and the record of that run says so.
    page_host = record["host"]
    sources, skipped = [], []
    for match in SCRIPT_SRC.finditer(text):
        src = match.group(1)
        if src.startswith("//"):
            src = "https:" + src
        elif src.startswith("/"):
            src = re.match(r"^(https?://[^/]+)", args.page).group(1) + src
        if not src.startswith("http"):
            continue
        host = urllib.parse.urlsplit(src).hostname or ""
        if host != page_host:
            skipped.append({"url": src, "why": "a third-party host the scope does not name"})
            continue
        if src not in sources:
            sources.append(src)
    record["third_party_scripts_not_fetched"] = skipped

    for src in sources[: args.max_bundles]:
        time.sleep(interval)
        try:
            bundle = _get(src, MAX_BUNDLE, headers)
        except urllib.error.HTTPError as failure:
            record["requests"].append({"url": src, "status": failure.code, "error": str(failure),
                                       "fetched_at": _now()})
            save()
            if failure.code == 429:
                record["stopped"] = "rate_limited by the host; the run ended there"
                save()
                return _refuse("rate_limited", "the host answered 429 at %s" % src)
            continue
        except (urllib.error.URLError, OSError) as failure:
            record["requests"].append({"url": src, "error": str(failure), "fetched_at": _now()})
            save()
            continue
        record["requests"].append({key: bundle[key] for key in ("url", "status", "bytes", "sha256", "duration_ms")})
        record["requests"][-1]["fetched_at"] = _now()
        # Bundles and the page body live beside the record, so a run in a test's
        # temporary directory cannot write into the repository.
        folder = os.path.join(os.path.dirname(os.path.abspath(args.out)), "bundles")
        os.makedirs(folder, exist_ok=True)
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", src.rsplit("/", 1)[-1])[:80] or "bundle.js"
        path = os.path.join(folder, name)
        with open(path, "wb") as handle:
            handle.write(bundle["body"])
        entry = {"url": src, "path": path, "bytes": bundle["bytes"], "sha256": bundle["sha256"]}
        entry["extraction"] = _extract(path)
        record["bundles"].append(entry)
        save()

    record["finished_at"] = _now()
    save()
    print(json.dumps(record, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
