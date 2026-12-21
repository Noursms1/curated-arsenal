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
import sys
import time
import urllib.error
import urllib.request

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


def _get(url, limit, timeout=20):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    started = time.time()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read(limit)
        return {
            "url": url,
            "status": getattr(response, "status", 200),
            "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "duration_ms": int((time.time() - started) * 1000),
            "body": body,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--page", required=True, help="the page to fetch, on an in-scope host")
    parser.add_argument("--policy-sentence", help="the program's own words that permit this run")
    parser.add_argument("--automation-allowed", action="store_true",
                        help="the sentence above was read and does permit automated requests")
    parser.add_argument("--rate", type=int, default=12, help="requests per minute across this run")
    parser.add_argument("--max-bundles", type=int, default=2)
    parser.add_argument("--out", default="cases/bundle-pull.json")
    args = parser.parse_args(argv)

    if not args.policy_sentence or not args.automation_allowed:
        return _refuse("no_permission_record",
                       "this run sends requests to a host, so the program's own sentence and the fact that "
                       "it was read are part of the record; neither is supplied, and a fetch without them "
                       "is a request nobody can audit")
    if not re.match(r"^https?://[A-Za-z0-9.-]+", args.page):
        return _refuse("not_a_url", "%r is not an http(s) URL" % args.page)

    interval = 60.0 / max(1, args.rate)
    record = {
        "tool": "bundle_pull",
        "page": args.page,
        "host": re.match(r"^https?://([A-Za-z0-9.-]+)", args.page).group(1),
        "started_at": _now(),
        "rate_per_minute": args.rate,
        "policy_sentence": args.policy_sentence,
        "automation_allowed": True,
        "requests": [],
        "bundles": [],
        "stopped": None,
    }

    def save():
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=1)
            handle.write("\n")

    try:
        page = _get(args.page, MAX_PAGE)
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as failure:
        record["stopped"] = "page_unreadable: %s" % failure
        save()
        return _refuse("unreadable", "the page could not be read: %s" % failure)
    record["requests"].append({key: page[key] for key in ("url", "status", "bytes", "sha256", "duration_ms")})
    record["requests"][-1]["fetched_at"] = _now()
    text = page["body"].decode("utf-8", "replace")
    save()

    sources = []
    for match in SCRIPT_SRC.finditer(text):
        src = match.group(1)
        if src.startswith("//"):
            src = "https:" + src
        elif src.startswith("/"):
            src = re.match(r"^(https?://[^/]+)", args.page).group(1) + src
        if src.startswith("http") and src not in sources:
            sources.append(src)

    for src in sources[: args.max_bundles]:
        time.sleep(interval)
        try:
            bundle = _get(src, MAX_BUNDLE)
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
        folder = os.path.join("cases", "bundles")
        os.makedirs(folder, exist_ok=True)
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", src.rsplit("/", 1)[-1])[:80] or "bundle.js"
        path = os.path.join(folder, name)
        with open(path, "wb") as handle:
            handle.write(bundle["body"])
        record["bundles"].append({"url": src, "path": path, "bytes": bundle["bytes"],
                                  "sha256": bundle["sha256"]})
        save()

    record["finished_at"] = _now()
    save()
    print(json.dumps(record, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
