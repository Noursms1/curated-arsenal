#!/usr/bin/env python3
# CATEGORY: Recon
"""Turn a saved Intigriti program record into the inventory a run is planned against.

Reads the JSON the Intigriti researcher API returns for one program - saved by the
app, by `curl`, or by hand - and writes one artefact: every asset with its type,
its tier and whether this repository can reach it; the rules of engagement as
fields rather than prose (the automated-tooling rate, the user agent, the required
header, safe harbour, the @intigriti.me request); and every gap between what the
program published and what a run can honour, named with the sentence that matters.

It exists because Intigriti publishes a program's rules as fields, and the app was
still asking a person to type a handle. A scope that comes from the platform is a
scope whose version ids can be quoted; a scope typed in is a memory of a page.

Zero network requests: it reads a file. That is the limit that matters - a stale
file is a stale inventory, and the version ids in the output are what say so. It
also cannot see a prose exclusion: an asset is out of scope here when its tier
says so, and a sentence in the rules description that excludes something is
carried as text for a person to read.

Usage:
    python intigriti_scope_manifest.py program.json [--username noursms] [--target https://api.example.com/v1] [--out manifest.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import _contract

_contract.count_requests()
_contract.count_reads()

# The asset model, the tier vocabulary and the manifest live in engine/, beside the
# gate that reads the same config: one definition of what Intigriti's fields mean,
# used by the tool, the pipeline and the report.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import intigriti_report  # noqa: E402

TOOL = "intigriti_scope_manifest"
VERSION = "1.0.0"


def program_of(payload):
    """The program record inside whatever the caller saved.

    Three shapes arrive here: the API's own program object, the app's
    `/api/intigriti/programs/<id>` response (which wraps it under `program`), and a
    wrapper of the caller's own. The record is the object that carries `domains` or
    `rulesOfEngagement`; anything else is a file this tool cannot read, and saying
    so is better than reporting an empty scope.
    """
    if not isinstance(payload, dict):
        raise ValueError("the file does not hold a JSON object")
    for key in ("program", "data", "record"):
        inner = payload.get(key)
        if isinstance(inner, dict) and ("domains" in inner or "rulesOfEngagement" in inner):
            return inner
    if "domains" in payload or "rulesOfEngagement" in payload:
        return payload
    raise ValueError("no program record in this file: expected an object carrying domains or "
                     "rulesOfEngagement, or one that wraps it under program, data or record")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", metavar="FILE",
                        help="a saved Intigriti program record (the researcher API's program object)")
    parser.add_argument("--username", help="the researcher's Intigriti username, for a program whose "
                                           "header or user agent names it")
    parser.add_argument("--target", help="a target to place against the program's assets")
    parser.add_argument("--out", metavar="FILE", help="where to write the JSON artefact")
    args = parser.parse_args(argv)

    try:
        with open(args.program, encoding="utf-8") as handle:
            payload = json.load(handle)
        program = program_of(payload)
    except (OSError, ValueError) as failure:
        print("%s: %s" % (TOOL, failure), file=sys.stderr)
        return 2

    inventory = intigriti_report.manifest(program, username=args.username)
    if args.target:
        inventory["target"] = intigriti_report.match_target(
            inventory["assets"]["rows"], args.target)
        inventory["target"]["asked"] = args.target

    program_block = inventory["program"]
    assets = inventory["assets"]
    gaps = inventory["gaps"]
    formable = [gap for gap in gaps if gap.get("formable") is False]
    payload = _contract.report(
        tool=TOOL,
        target=program_block.get("handle") or program_block.get("id") or "the program",
        status="completed",
        summary="%s: %d asset(s), %d in scope, %d out of scope; rate %s; %d gap(s)%s." % (
            program_block.get("handle") or "program", assets["count"], assets["in_scope"],
            assets["out_of_scope"],
            inventory["rules"]["automated_tooling_per_second"]
            if inventory["rules"]["automated_tooling_per_second"] is not None else "not stated",
            len(gaps),
            "; %d rule(s) a run cannot form" % len(formable) if formable else "",
        ),
        findings=[],
        results=inventory,
        diagnostics=[{"check": "intigriti_api", "message": item} for item in []],
        extra={"version": VERSION,
               "scope_note": "this tool sends nothing: the inventory is read from a saved record, "
                             "and the version ids in it are the record's own"},
    )
    body = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(body)
    else:
        sys.stdout.write(body)

    print("%s: %d asset(s), %d in scope, %d out of scope" % (
        program_block.get("handle") or "program", assets["count"], assets["in_scope"],
        assets["out_of_scope"]), file=sys.stderr)
    print("%s: rate %s, header %s" % (
        TOOL,
        inventory["rules"]["automated_tooling_per_second"]
        if inventory["rules"]["automated_tooling_per_second"] is not None else "not stated",
        "published" if inventory["rules"]["request_header"] else "none"), file=sys.stderr)
    for gap in gaps:
        print("%s: gap %s - %s" % (TOOL, gap["id"], gap["detail"]), file=sys.stderr)
    if inventory.get("target"):
        target = inventory["target"]
        print("%s: %s is %s - %s" % (
            TOOL, target.get("asked"), "in scope" if target.get("in_scope") else "not in scope",
            target.get("reason")), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
