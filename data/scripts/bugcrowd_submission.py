#!/usr/bin/env python3
# CATEGORY: Recon
"""Write a finding as a Bugcrowd submission draft, with its VRT entry and the platform's refusals.

Bugcrowd's form is not HackerOne's and not Intigriti's. The severity is a pick
from the Vulnerability Rating Taxonomy - a category, a sub-category or a variant,
with the priority the taxonomy suggests - and not a CVSS score. The target is one
of the engagement's own targets. The description is asked for as Overview,
Walkthrough and POC, Vulnerability Evidence and Demonstrated Impact. A report
written for another platform and translated at submission time is written twice,
and the second writing is the hurried one.

So this tool composes the draft once, and refuses the draft that could not be a
submission:

  * a target that is not in the engagement's in-scope list, or one that appears in
    its out-of-scope rows - Bugcrowd's terms put testing on the listed systems only;
  * a finding the taxonomy does not describe, or one whose VRT entry the engagement
    excludes. The entry is never forced: an unmapped finding comes back with the
    candidates a person can choose from;
  * a description over the form's 25,000 characters, or one with no reproduction
    steps, or a report with no proof of concept at all - the code of conduct closes
    those and asks for them again;
  * a proof of concept hosted on a public file or video site, which the terms ask
    for as an attachment instead;
  * a class on Bugcrowd's own non-qualifying list, unless the finding shows the
    chained attack the list asks for;
  * a report with no human-review attestation, or one created with GenAI help whose
    confidentiality condition is not attested.

What it will not do: it does not submit (the Hacker API's create-submission
endpoint is documented as coming soon), it does not convert a CVSS score into a
VRT entry or the other way round, and it does not choose a VRT entry for a finding
the taxonomy does not cover.

Usage:
    python bugcrowd_submission.py finding.json --manifest manifest.json --conduct conduct.json [--out draft.json]
    python bugcrowd_submission.py finding.json --scope scope.json --brief brief.json --engagement engagement.json --conduct conduct.json

A finding file may carry one finding or a batch under `findings`. A batch is
checked against the platform's own enforcement: every report needs its own
attestation, and the batch may not exceed the cap this build carries toward
submission, because the enforcement is counted in invalid reports.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import _contract

_contract.count_requests()
_contract.count_reads()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import bugcrowd_calibration, bugcrowd_conduct, bugcrowd_report  # noqa: E402

TOOL = "bugcrowd_submission"
VERSION = "1.0.0"


def _load(path, label):
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except OSError as failure:
        raise ValueError("%s: %s" % (label, failure)) from failure
    except ValueError as failure:
        raise ValueError("%s is not JSON: %s" % (label, failure)) from failure
    if not isinstance(payload, (dict, list)):
        raise ValueError("%s: the file holds neither an object nor a list" % label)
    return payload


def _manifest_from(payload):
    """A manifest, from the manifest tool's output or from a saved engagement bundle."""
    if isinstance(payload, dict):
        for key in ("results", "manifest"):
            inner = payload.get(key)
            if isinstance(inner, dict) and "engagement" in inner and "scope" in inner:
                return inner
        if "engagement" in payload and "scope" in payload:
            return payload
    return None


def _conduct_from(payload):
    """A conduct verdict, from a run record, the gate's own output, or its answers."""
    if not isinstance(payload, dict):
        return bugcrowd_conduct.verdict(None)
    for key in ("bugcrowd_conduct", "conduct", "attestation"):
        inner = payload.get(key)
        if isinstance(inner, dict):
            payload = inner
            break
    if payload.get("status") in (bugcrowd_conduct.ALLOWED, bugcrowd_conduct.BLOCKED):
        return payload
    if "answers" in payload and isinstance(payload["answers"], dict):
        return bugcrowd_conduct.verdict(dict(payload["answers"]))
    return bugcrowd_conduct.verdict(payload)


def _findings_of(payload):
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict) and isinstance(payload.get("findings"), list):
        return [item for item in payload["findings"] if isinstance(item, dict)]
    if isinstance(payload, dict) and isinstance(payload.get("finding"), dict):
        return [payload["finding"]]
    return [payload] if isinstance(payload, dict) else []


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("finding", metavar="FILE", help="the finding as JSON, or a batch under `findings`")
    parser.add_argument("--manifest", metavar="FILE",
                        help="the inventory from bugcrowd_scope_manifest.py")
    parser.add_argument("--scope", metavar="FILE", help="a saved scope record, when no manifest was written")
    parser.add_argument("--brief", metavar="FILE", help="a saved brief record, with --scope")
    parser.add_argument("--engagement", metavar="FILE", help="a saved engagement record, with --scope")
    parser.add_argument("--conduct", metavar="FILE",
                        help="the platform's attestation, as answers or as a recorded verdict")
    parser.add_argument("--out", metavar="FILE", help="where to write the draft")
    args = parser.parse_args(argv)

    if not args.manifest and not args.scope:
        parser.error("one of --manifest or --scope is required: a submission needs the engagement's "
                     "targets to be reported against")
    if not args.conduct:
        parser.error("--conduct is required: Bugcrowd's code of conduct requires the researcher to "
                     "review and validate the report before submitting it, and to keep program "
                     "information out of any GenAI tool used on it")

    try:
        findings = _findings_of(_load(args.finding, "finding"))
        if not findings:
            raise ValueError("finding: the file carries no finding")
        conduct = _conduct_from(_load(args.conduct, "conduct"))
        if args.manifest:
            inventory = _manifest_from(_load(args.manifest, "manifest"))
            if inventory is None:
                raise ValueError("manifest: the file is not the output of bugcrowd_scope_manifest.py")
        else:
            scope = _load(args.scope, "scope")
            brief = _load(args.brief, "brief") if args.brief else {}
            engagement = _load(args.engagement, "engagement") if args.engagement else {}
            inventory = bugcrowd_report.manifest(engagement, scope, brief)
    except (OSError, ValueError) as failure:
        print("%s: %s" % (TOOL, failure), file=sys.stderr)
        return 2

    composed = [bugcrowd_report.compose(item, inventory, conduct=conduct) for item in findings]
    # The per-run cap and the program's own count, together: the cap resets when a run
    # starts and the count does not, so a batch that fits the cap can still cross the
    # program's limit. The program handle comes from the engagement the drafts are
    # reported against, so the ledger read is the one that belongs to this program.
    volume = bugcrowd_calibration.run_verdict(
        [{"finding_id": item.get("title") or index, "attestation": conduct.get("answers")}
         for index, item in enumerate(findings)],
        config=bugcrowd_conduct.load(),
        program=str((inventory.get("engagement") or {}).get("program")
                    or (inventory.get("engagement") or {}).get("code") or "").strip() or None,
    )
    blocking = [problem for result in composed for problem in result["problems"] if problem.get("blocking")]
    warnings = [problem for result in composed for problem in result["problems"] if not problem.get("blocking")]
    ready = [result["draft"] for result in composed if result["draft"]]
    engagement_block = inventory.get("engagement") or {}

    if volume.get("status") != bugcrowd_conduct.ALLOWED:
        summary = "%s: not submittable - %s" % (
            engagement_block.get("code") or "engagement", volume.get("message"))
    else:
        summary = "%s: %s" % (
            engagement_block.get("code") or "engagement",
            "submission draft ready (%d field(s))" % len((ready[0] or {}).get("fields") or [])
            if ready else "not submittable: %d problem(s)" % len(blocking))
    if warnings:
        summary += "; %d note(s)" % len(warnings)

    payload = _contract.report(
        tool=TOOL,
        target=engagement_block.get("code") or engagement_block.get("id") or "the engagement",
        status="completed",
        summary=summary + ".",
        findings=[],
        results={
            "state": bugcrowd_report.READY if ready and not blocking else bugcrowd_report.REFUSED,
            "drafts": ready,
            "problems": [problem for result in composed for problem in result["problems"]],
            "vrt": [result["vrt"] for result in composed],
            "target_match": [result["target_match"] for result in composed],
            "volume": volume,
            "calibration": volume.get("calibration"),
        },
        diagnostics=[],
        extra={
            "version": VERSION,
            "submission_note": "composed here and submitted through Bugcrowd's web form: the Hacker "
                               "API's create-submission endpoint is documented as coming soon",
        },
    )
    body = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(body)
    else:
        sys.stdout.write(body)

    print("%s: %s" % (TOOL, summary), file=sys.stderr)
    for result in composed:
        mapping = result["vrt"]
        print("%s: vrt %s - %s" % (
            TOOL, (mapping.get("entry") or {}).get("path") or "unmapped",
            (mapping.get("priority") or {}).get("state")), file=sys.stderr)
        for problem in result["problems"]:
            print("%s: %s %s - %s" % (
                TOOL, "refused" if problem.get("blocking") else "note",
                problem.get("field"), problem.get("reason")), file=sys.stderr)
    if volume.get("status") != bugcrowd_conduct.ALLOWED:
        print("%s: volume refused - %s" % (TOOL, volume.get("message")), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
