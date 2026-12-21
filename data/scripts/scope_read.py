#!/usr/bin/env python3
"""Read a program's scope and policy from saved responses, and pull out the rules that govern traffic.

Zero network requests. This tool reads files a caller already saved - a HackerOne
structured-scopes page, and either the program object that carries the policy text
or the policy text on its own - and writes one JSON artefact: what the scope call
returned, which identifiers are malformed, and the sentences that say how traffic
must identify itself, what a test account must be called, and whether a rate is
stated at all.

It exists because a hunt went out with the wrong header. The program's own sentence
asking for it was in the policy, and nothing in the pipeline had read the policy
before the first request.

Limits, declared: no network at all, so it cannot fetch a scope page or a policy and
will not pretend to - a missing file is an error, not an empty result; it extracts
sentences by pattern and does not interpret intent, so a rule phrased in a way its
patterns do not match is reported as not found, never as absent; and a rate reported
as not stated means the terms this tool searched found no rate figure in the text it
was given, which is not the same as the program having no rate rule anywhere.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import sys

RATE_TERMS = [
    "rate limit", "rate-limit", "requests per second", "requests per minute",
    "requests per hour", "per second", "per minute", "per hour", "throttl",
    "load test", "req/s", "rps",
]
RATE_VALUE = re.compile(
    r"\b\d[\d,\.]*\s*(?:requests?\s*)?(?:per|/)\s*(?:second|sec|minute|min|hour|hr)\b", re.I)
HEADER_FORM = re.compile(r"\b(X-[A-Za-z0-9-]+)\s*:\s*([A-Za-z0-9]+)\s*-\s*<([A-Za-z0-9_.\-]+)>")
ACCOUNT_RULE = re.compile(r"(?:must|should|has to|have to)\s+(?:include|contain)", re.I)
USERNAME_WORD = re.compile(r"user\s?name|account\s+name", re.I)
QUOTED_TOKEN = re.compile(r"[\"'\u201c\u201d\u2018\u2019*]{1,4}([A-Za-z0-9][A-Za-z0-9_.\-]{2,})")
SCANNER_RULE = re.compile(
    r"automated\s+(?:scanners?|tools?|scanning|scans)[^.]{0,160}?(?:without|no)\s+"
    r"(?:additional\s+)?(?:analysis|context)", re.I)


def _quote(text, match, before=90, after=170):
    """The matched sentence with its context, starting at a sentence boundary when there is one.

    A quote that begins mid-word ("ble, use the following header") is evidence a
    reader has to repair before they can check it, so the start walks forward to the
    last sentence end inside the window.
    """
    start = max(0, match.start() - before)
    prefix = text[start:match.start()]
    boundary = max(prefix.rfind(". "), prefix.rfind("\n"), prefix.rfind("! "), prefix.rfind("? "))
    if boundary != -1:
        start = start + boundary + 1
    end = min(len(text), match.end() + after)
    quote = re.sub(r"\s+", " ", text[start:end]).strip()
    return re.sub(r"^[-*\u2022]+\s*", "", quote)


def _sha(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def load_pages(paths):
    pages = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            pages.append(json.load(handle))
    return pages


def assets_of(pages):
    rows = []
    for page in pages:
        for entry in page.get("data") or []:
            attributes = entry.get("attributes") or {}
            rows.append(attributes)
    return rows


def summarise(pages):
    """What the scope call returned, counted from the pages themselves."""
    rows = assets_of(pages)
    eligible = [row for row in rows if row.get("eligible_for_submission")]

    def by_type(selection):
        return dict(sorted(collections.Counter(
            row.get("asset_type") for row in selection).items()))

    return {
        "pages_read": len(pages),
        "next_link": (pages[-1].get("links") or {}).get("next") if pages else None,
        "assets_returned": len(rows),
        "eligible": len(eligible),
        "by_type_all": by_type(rows),
        "by_type_eligible": by_type(eligible),
    }


def quirks(assets):
    """Identifiers a caller would copy into a different name by accident."""
    found = []
    types = collections.defaultdict(set)
    for row in assets:
        types[row.get("asset_identifier")].add(row.get("asset_type"))
    for row in assets:
        identifier = row.get("asset_identifier") or ""
        if identifier != identifier.strip():
            found.append({"asset": identifier, "type": row.get("asset_type"),
                          "quirk": "leading or trailing whitespace"})
        if re.search(r"\s+\.", identifier):
            found.append({"asset": identifier, "type": row.get("asset_type"),
                          "quirk": "a space before the dot in the hostname"})
    for identifier, kinds in types.items():
        if len(kinds) > 1:
            found.append({"asset": identifier, "types": sorted(kinds),
                          "quirk": "the same identifier is listed under more than one asset type"})
    return found


def _account_phrase(policy):
    """The phrase a test account's username must carry, or None.

    Two conditions, both required: a sentence that says a name must include
    something, and that same sentence mentioning a username. Without the second,
    "reports must include reproduction steps" reads as an account rule - the first
    version of this did exactly that, and the test that caught it is in the suite.
    """
    for sentence in re.split(r"(?<=[.!?])\s+|\n", policy):
        if not (ACCOUNT_RULE.search(sentence) and USERNAME_WORD.search(sentence)):
            continue
        quoted = QUOTED_TOKEN.search(sentence)
        if quoted:
            return {"phrase": quoted.group(1), "quote": re.sub(r"\s+", " ", sentence).strip()}
    return None


def traffic_rules(policy):
    """The sentences that govern traffic, quoted, and a rate stated or explicitly not."""
    rules = {"policy_chars": len(policy)}

    header = HEADER_FORM.search(policy)
    rules["header"] = ({
        "name": header.group(1),
        "value_form": "%s-%s" % (header.group(2), "<%s>" % header.group(3)),
        "quote": _quote(policy, header),
    } if header else None)

    rules["test_account_phrase"] = _account_phrase(policy)

    scanner = SCANNER_RULE.search(policy)
    rules["automated_scanner_exclusion"] = ({"quote": _quote(policy, scanner)} if scanner else None)

    rate = RATE_VALUE.search(policy)
    rules["rate"] = ({
        "stated": True,
        "quote": _quote(policy, rate),
        "terms_searched": RATE_TERMS,
    } if rate else {
        "stated": False,
        "quote": None,
        "terms_searched": RATE_TERMS,
        "means": "no rate figure in the text this tool was given, so any rate used is the hunter's and is recorded as the hunter's",
    })
    return rules


def read(scope_paths, policy_path=None, program_path=None, program=None):
    """The whole artefact: scope facts, identifier quirks and traffic rules, from files only."""
    pages = load_pages(scope_paths)
    policy = ""
    if policy_path:
        with open(policy_path, encoding="utf-8") as handle:
            policy = handle.read()
    elif program_path:
        with open(program_path, encoding="utf-8") as handle:
            body = json.load(handle)
        attributes = body.get("attributes") if isinstance(body, dict) else None
        if attributes is None and isinstance(body, dict):
            attributes = (body.get("data") or {}).get("attributes") or {}
        policy = (attributes or {}).get("policy") or ""
    rows = assets_of(pages)
    found = quirks(rows)
    inputs = [{"file": path, "sha256": _sha(path)} for path in scope_paths]
    inputs += [{"file": path, "sha256": _sha(path)}
               for path in (policy_path, program_path) if path]
    return {
        "program": program,
        "generator": "scripts/scope_read.py",
        "inputs": inputs,
        "scope": summarise(pages),
        "identifier_quirks": {"count": len(found), "rows": found},
        "traffic_rules": traffic_rules(policy),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read saved scope pages and a program policy, and write the scope facts and the traffic rules as JSON. No network requests.")
    parser.add_argument("--program", help="program handle, recorded in the output")
    parser.add_argument("--scopes", nargs="+", metavar="FILE",
                        help="one or more saved structured-scopes page JSON files, in page order")
    parser.add_argument("--policy", metavar="FILE", help="the policy text as saved")
    parser.add_argument("--program-json", metavar="FILE",
                        help="the saved program object; its policy field is read when --policy is not given")
    parser.add_argument("--out", metavar="FILE", help="where to write the JSON artefact")
    args = parser.parse_args(argv)

    if not args.scopes:
        parser.error("--scopes needs at least one saved scope page")
    if not args.policy and not args.program_json:
        parser.error("one of --policy or --program-json is required: without the policy there are no traffic rules to read")

    artefact = read(args.scopes, args.policy, args.program_json, args.program)

    body = json.dumps(artefact, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(body)
    else:
        sys.stdout.write(body)

    scope = artefact["scope"]
    rules = artefact["traffic_rules"]
    print("scope: %d pages, %d assets, %d eligible, next link %s" % (
        scope["pages_read"], scope["assets_returned"], scope["eligible"],
        "present" if scope["next_link"] else "absent"), file=sys.stderr)
    print("header: %s" % (rules["header"]["name"] if rules["header"] else "not found"), file=sys.stderr)
    print("rate: %s" % ("stated" if rules["rate"]["stated"] else "not stated in this text"), file=sys.stderr)
    print("identifier quirks: %d" % artefact["identifier_quirks"]["count"], file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
