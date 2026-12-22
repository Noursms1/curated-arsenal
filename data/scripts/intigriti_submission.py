#!/usr/bin/env python3
# CATEGORY: Recon
"""Write a finding as an Intigriti submission draft, in the fields their form asks for.

Intigriti's form is not HackerOne's: the asset is chosen from the program's own
list, the severity is read from a CVSS score on a five-level scale (Low 0.1-3.9,
Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-9.4, Exceptional 9.5-10.0), the impact
is asked for as technical, user and compliance, and the code of conduct asks for
the use of AI to be disclosed. A report written for one platform and translated at
submission time is written twice, and the second writing is the hurried one.

So this tool composes the draft once, and refuses the draft that could not be a
submission:

  * a finding whose asset is not in the program's in-scope assets, or whose
    endpoint is not under the asset it names;
  * a severity that contradicts its own CVSS score, and an informational finding
    with no level on Intigriti's scale to sit under;
  * a finding with no evidence, which is the unverified output the code of
    conduct says may be closed without response;
  * a proof of concept or recording hosted off the platform, which the code of
    conduct asks for as an attachment instead;
  * a run with no attestation, or one that used AI with nothing said about how.

What it will not do: it does not submit (the researcher API has no submission
endpoint - both paths answer 404), it does not choose the vulnerability type from
Intigriti's own list (the API does not carry the list, so the value is a
suggestion), and it does not compute a CVSS base score from a vector. It reports
the score it was given and refuses a vector that is not CVSS 3.0, 3.1 or 4.0.

Usage:
    python intigriti_submission.py finding.json --manifest manifest.json --conduct conduct.json [--out draft.json]
    python intigriti_submission.py finding.json --program program.json --conduct conduct.json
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
from engine import intigriti_conduct, intigriti_report  # noqa: E402

TOOL = "intigriti_submission"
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


def _manifest_from(payload):
    """A manifest, from the manifest tool's output or from a saved program record."""
    for key in ("results", "manifest"):
        inner = payload.get(key)
        if isinstance(inner, dict) and "assets" in inner and "program" in inner:
            return inner
    return None


def _conduct_from(payload):
    """A conduct verdict, from a run record, the gate's own output, or its answers.

    Three shapes are accepted because the record travels: the gate's verdict as
    `engine.intigriti_conduct.verdict` returns it, the smaller block a run record
    keeps, and the raw answers on their own - in which case the gate is run here,
    against the same config the app uses.
    """
    for key in ("intigriti_conduct", "conduct", "attestation"):
        inner = payload.get(key)
        if isinstance(inner, dict):
            payload = inner
            break
    if payload.get("status") in (intigriti_conduct.ALLOWED, intigriti_conduct.BLOCKED):
        return payload
    if "answers" in payload and isinstance(payload["answers"], dict):
        answers = dict(payload["answers"])
        answers.setdefault("ai_used", payload.get("ai_used"))
        answers.setdefault("ai_disclosure", payload.get("ai_disclosure"))
        return intigriti_conduct.verdict(answers)
    return intigriti_conduct.verdict(payload)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("finding", metavar="FILE", help="the finding as JSON")
    parser.add_argument("--manifest", metavar="FILE",
                        help="the inventory from intigriti_scope_manifest.py")
    parser.add_argument("--program", metavar="FILE",
                        help="a saved program record, when no manifest was written first")
    parser.add_argument("--conduct", metavar="FILE",
                        help="the code-of-conduct attestation, as answers or as a recorded verdict")
    parser.add_argument("--out", metavar="FILE", help="where to write the draft")
    args = parser.parse_args(argv)

    if not args.manifest and not args.program:
        parser.error("one of --manifest or --program is required: a submission needs the "
                     "program's assets to be reported against")
    if not args.conduct:
        parser.error("--conduct is required: Intigriti's code of conduct asks the researcher to "
                     "attest that the finding was directly discovered, tested and understood, and "
                     "to disclose any use of AI")

    try:
        finding = _load(args.finding, "finding")
        conduct = _conduct_from(_load(args.conduct, "conduct"))
        if args.manifest:
            inventory = _manifest_from(_load(args.manifest, "manifest"))
            if inventory is None:
                raise ValueError("manifest: the file is not the output of "
                                 "intigriti_scope_manifest.py")
        else:
            payload = _load(args.program, "program")
            program = payload.get("program") if isinstance(payload.get("program"), dict) else payload
            inventory = intigriti_report.manifest(program)
    except (OSError, ValueError) as failure:
        print("%s: %s" % (TOOL, failure), file=sys.stderr)
        return 2

    composed = intigriti_report.compose(finding, inventory, conduct=conduct)
    blocking = [item for item in composed["problems"] if item.get("blocking")]
    warnings = [item for item in composed["problems"] if not item.get("blocking")]
    program_block = inventory.get("program") or {}
    summary = "%s: %s" % (
        program_block.get("handle") or "program",
        "submission draft ready (%d field(s))" % len((composed.get("draft") or {}).get("fields") or [])
        if composed["state"] == intigriti_report.READY
        else "not submittable: %d problem(s)" % len(blocking))
    if warnings:
        summary += "; %d note(s)" % len(warnings)

    payload = _contract.report(
        tool=TOOL,
        target=program_block.get("handle") or program_block.get("id") or "the program",
        status="completed",
        summary=summary + ".",
        findings=[],
        results=composed,
        diagnostics=[],
        extra={"version": VERSION,
               "submission_note": "composed here and submitted through Intigriti's web form: the "
                                  "researcher API has no submission endpoint"},
    )
    body = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(body)
    else:
        sys.stdout.write(body)

    print("%s: %s" % (TOOL, summary), file=sys.stderr)
    for item in composed["problems"]:
        print("%s: %s %s - %s" % (
            TOOL, "refused" if item.get("blocking") else "note", item.get("field"),
            item.get("reason")), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
