#!/usr/bin/env python3
# CATEGORY: Recon
"""Turn a saved Bugcrowd engagement, scope and brief into the inventory a run is planned against.

Reads the JSON the Hacker API returns for one engagement - saved by the app, by
`curl`, or by hand - and writes one artefact: every in-scope target with its type,
its value and whether this repository can reach it; the out-of-scope rows with
their reasons; the engagement's own VRT exclusions; the brief as structured facts
plus its markdown kept whole; the automation rule and rate the brief states, as
quotes; and every gap between what the engagement published and what a run can
honour, named with the sentence that matters.

It exists because Bugcrowd publishes a scope as data and a brief as prose, and the
app was still asking a person to type a handle. A scope that comes from the
platform is a scope whose versions can be quoted: the scope's `last_updated_at`
and the brief's `version_id` are in the output, so an inventory can be tied to the
record it came from instead of to the day it was printed.

Zero network requests: it reads files. That is the limit that matters - a stale
file is a stale inventory, and the versions in the output are what say so. It also
cannot see a prose exclusion: an asset is out of scope here when the scope object
says so, and a sentence in the brief that excludes something is carried as text
for a person to read.

Usage:
    python bugcrowd_scope_manifest.py engagement.json --scope scope.json --brief brief.json [--handle NAME] [--target HOST] [--out manifest.json]
    python bugcrowd_scope_manifest.py bundle.json [--out manifest.json]

A bundle is one file carrying the three records under `engagement`, `scope` and
`brief`, which is what the app's own `/api/bugcrowd/engagements/<id>` response
holds.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import _contract

_contract.count_requests()
_contract.count_reads()

# The inventory, the target matching and the brief reading live in engine/, beside
# the gate that reads the same config: one definition of what Bugcrowd's fields
# mean, used by the tool, the pipeline and the report.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import bugcrowd_report  # noqa: E402

TOOL = "bugcrowd_scope_manifest"
VERSION = "1.0.0"


def _load(path, label):
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except OSError as failure:
        raise ValueError("%s: %s" % (label, failure)) from failure
    except ValueError as failure:
        raise ValueError("%s is not JSON: %s" % (label, failure)) from failure
    if not isinstance(payload, dict):
        raise ValueError("%s: the file does not hold a JSON object" % label)
    return payload


def _record(payload, key):
    """One of the three records, from a wrapper or from the file itself.

    Three shapes arrive here: the API's own object, the app's response (which
    wraps the three under `engagement`, `scope` and `brief`), and a wrapper of the
    caller's own under `data`. The record is the object that carries the fields
    the key names; anything else is a file this tool cannot read, and saying so is
    better than reporting an empty scope.
    """
    for wrapper in (key, "data"):
        inner = payload.get(wrapper)
        if isinstance(inner, dict):
            return inner
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", metavar="FILE",
                        help="a saved engagement record, or a bundle carrying engagement, scope and brief")
    parser.add_argument("--scope", metavar="FILE", help="the scope record, when it is its own file")
    parser.add_argument("--brief", metavar="FILE", help="the brief record, when it is its own file")
    parser.add_argument("--handle", help="the researcher's Bugcrowd handle, for a brief that names it")
    parser.add_argument("--target", help="a target to place against the engagement's scope")
    parser.add_argument("--out", metavar="FILE", help="where to write the JSON artefact")
    args = parser.parse_args(argv)

    try:
        payload = _load(args.bundle, "bundle")
        engagement = _record(payload, "engagement")
        if args.scope:
            scope = _load(args.scope, "scope")
        else:
            scope = payload.get("scope") if isinstance(payload.get("scope"), dict) else {}
        if args.brief:
            brief = _load(args.brief, "brief")
        else:
            brief = payload.get("brief") if isinstance(payload.get("brief"), dict) else {}
        if not scope:
            raise ValueError(
                "no scope in this file: a Bugcrowd inventory is planned against the engagement's "
                "scope object, and a file without one is not one")
    except (OSError, ValueError) as failure:
        print("%s: %s" % (TOOL, failure), file=sys.stderr)
        return 2

    inventory = bugcrowd_report.manifest(engagement, scope, brief, handle=args.handle)
    if args.target:
        match = bugcrowd_report.match_target(inventory["scope"]["in_scope"], args.target)
        out_hit = bugcrowd_report.match_out_of_scope(inventory["scope"]["out_of_scope"], args.target)
        inventory["target"] = dict(match, asked=args.target,
                                   out_of_scope_row=out_hit)

    engagement_block = inventory["engagement"]
    counts = inventory["scope"]["counts"]
    gaps = inventory["gaps"]
    summary = "%s: %d target(s) in scope, %d out of scope, %d class exclusion(s); rate %s; %d gap(s)." % (
        engagement_block.get("code") or engagement_block.get("id") or "engagement",
        counts["in_scope"], counts["out_of_scope"], counts["vrt_exclusions"],
        ("%s/s" % inventory["rules"]["brief_rate_per_second"]
         if inventory["rules"]["brief_rate_per_second"] is not None else "not stated by the brief"),
        len(gaps),
    )

    payload = _contract.report(
        tool=TOOL,
        target=engagement_block.get("code") or engagement_block.get("id") or "the engagement",
        status="completed",
        summary=summary,
        findings=[],
        results=inventory,
        diagnostics=[],
        extra={
            "version": VERSION,
            "scope_note": "this tool sends nothing: the inventory is read from saved records, and "
                          "the scope's last_updated_at and the brief's version_id are the record's own",
        },
    )
    body = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(body)
    else:
        sys.stdout.write(body)

    print("%s: %s" % (TOOL, summary), file=sys.stderr)
    for gap in gaps:
        print("%s: gap %s - %s" % (TOOL, gap["id"], gap["detail"]), file=sys.stderr)
    if inventory.get("target"):
        target = inventory["target"]
        print("%s: %s is %s - %s" % (
            TOOL, target.get("asked"),
            "in scope" if target.get("in_scope") else "not in scope",
            target.get("reason")), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
