#!/usr/bin/env python3
"""Plan a run, approve it, and check that the approval still names it.

A run that publishes something is held to three records, and this command is where a
person meets them:

    python3 scripts/run_plan.py plan benchmark --out /tmp/plan.json
    python3 scripts/run_plan.py show /tmp/plan.json
    python3 scripts/run_plan.py approve /tmp/plan.json --by "Nour" --words "..." 
    python3 scripts/run_plan.py verify /tmp/plan.json
    python3 scripts/run_plan.py actuals /tmp/plan.json

`plan` builds the document from the repository - the steps from `engine/controls.py`,
the schedule from `docs/TOOL-MATRIX.md`, the hashes from the files - and refuses when
they disagree. `approve` records a decision someone made; it does not make one, and it
names who and what they said. `verify` is the guard the executor runs before any work:
it recomputes the plan's hash and refuses an approval that names a different one.

Exit codes, the same convention as `scripts/preflight.py`:

    0  the plan is the approved one, or the command did what it said
    1  refused, and the message says what to change
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import run_evidence, run_plan  # noqa: E402


def _summary(plan):
    lines = ["plan      %s" % plan["plan_sha256"],
             "kind      %s" % plan["kind"],
             "commit    %s (the code came from here; the commit that carries the plan may be "
             "newer)" % plan["code_commit"][:12],
             "dataset   %s" % plan.get("dataset"),
             "fixtures  %s" % plan["fixture_set_hash"]]
    denominators = plan.get("denominators") or {}
    lines.append("samples   %s positives + %s negatives = %s"
                 % (denominators.get("positives"), denominators.get("negatives"),
                    denominators.get("samples")))
    network = plan.get("network") or {}
    lines.append("network   %s, scope %s, fixtures declared at %s, %s %s expected"
                 % (network.get("mode"), ", ".join(network.get("scope") or []) or "none",
                    ", ".join(network.get("expected_hosts") or []) or "none",
                    network.get("expected_requests"), network.get("request_unit")))
    lines.append("writes    %s" % ", ".join(str(entry.get("path"))
                                            for entry in plan.get("writes") or []))
    lines.append("secrets   %s" % (", ".join(str(entry.get("name"))
                                             for entry in plan.get("secrets") or [])
                                   or "none"))
    lines.append("code      %s" % ", ".join(str(entry.get("path"))
                                            for entry in plan.get("code") or []))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--plan-dir", help="where plans, approvals and execution records live "
                                           "(default: $ARSENAL_RUN_PLANS or .arsenal/runs)")
    sub = parser.add_subparsers(dest="command", required=True)

    plan_cmd = sub.add_parser("plan", help="build a plan from the repository")
    plan_cmd.add_argument("kind", choices=["benchmark"])
    plan_cmd.add_argument("--out", help="write the plan here as well as into the plan "
                                        "directory")
    plan_cmd.add_argument("--timeout", type=int, default=45, help="per-sample timeout in seconds")

    show_cmd = sub.add_parser("show", help="read a plan and print what it would do")
    show_cmd.add_argument("plan")

    approve_cmd = sub.add_parser("approve", help="record a decision a person made")
    approve_cmd.add_argument("plan")
    approve_cmd.add_argument("--by", required=True, help="who approved it")
    approve_cmd.add_argument("--words", default="", help="what they said, in their words")
    approve_cmd.add_argument("--scope", default="one_run", choices=list(run_evidence.APPROVAL_SCOPES))
    approve_cmd.add_argument("--expires-at", dest="expires_at",
                             help="required for a template approval")

    verify_cmd = sub.add_parser("verify", help="the guard the executor runs before any work")
    verify_cmd.add_argument("plan")

    actuals_cmd = sub.add_parser("actuals", help="every execution record for a plan")
    actuals_cmd.add_argument("plan")

    release_cmd = sub.add_parser("release", help="give a claim back, as a recorded act")
    release_cmd.add_argument("plan")
    release_cmd.add_argument("--by", default=None,
                             help="ignored: the record names the operator identity the run is "
                                  "under ($ARSENAL_OPERATOR), never an argument")
    release_cmd.add_argument("--reason", required=True,
                             help="why; the record carries it")

    check_cmd = sub.add_parser("check", help="does every published report have a receipt "
                                             "that matches it")
    check_cmd.add_argument("plan")

    args = parser.parse_args(argv)

    if args.command == "plan":
        if args.kind != "benchmark":
            print("refused: this build knows one kind, `benchmark`", file=sys.stderr)
            return 1
        try:
            plan = run_plan.build_benchmark_plan(timeout=args.timeout)
        except run_plan.PlanError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        stored = run_plan.save(plan, directory=args.plan_dir)
        # The generation time is a fact about the file, not about the plan: it lives beside the
        # plan and the hash does not cover it. Written once, so it records when this content
        # was first generated rather than when it was last looked at.
        generated = os.path.join(os.path.dirname(stored), "generated.json")
        if not os.path.isfile(generated):
            with open(generated, "w", encoding="utf-8") as handle:
                json.dump({"plan_sha256": plan["plan_sha256"],
                           "generated_at": datetime.datetime.now(
                               datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
                          handle, indent=2, sort_keys=True)
                handle.write("\n")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as handle:
                json.dump(plan, handle, indent=2, sort_keys=True)
                handle.write("\n")
        if args.json:
            print(json.dumps({"plan_sha256": plan["plan_sha256"], "stored": stored,
                              "out": args.out}, indent=2))
        else:
            print(_summary(plan))
            print("stored    %s" % stored)
            print("generated %s (beside the plan, not covered by the hash)" % generated)
            if args.out:
                print("written   %s" % args.out)
        return 0

    if args.command == "show":
        try:
            plan = run_plan.load(args.plan)
        except run_plan.PlanError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(plan, indent=2, sort_keys=True))
        else:
            print(_summary(plan))
        return 0

    if args.command == "approve":
        try:
            plan = run_plan.load(args.plan)
            approval = run_evidence.approve(plan, args.by, words=args.words,
                                            scope=args.scope, expires_at=args.expires_at,
                                            directory=args.plan_dir)
        except run_plan.PlanError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(approval, indent=2, sort_keys=True))
        else:
            print("approved  plan %s" % approval["plan_sha256"][:12])
            print("by        %s at %s" % (approval["approved_by"], approval["approved_at"]))
            print("scope     %s%s" % (approval["scope"],
                                      " until %s" % approval["expires_at"]
                                      if approval.get("expires_at") else ""))
            if approval["words"]:
                print("words     %s" % approval["words"])
        return 0

    if args.command == "verify":
        try:
            plan = run_plan.load(args.plan)
            mandate = run_evidence.authorise(plan, directory=args.plan_dir)
            approval = mandate["approval"]
        except run_plan.PlanError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps({"plan_sha256": plan["plan_sha256"],
                              "approval": approval}, indent=2, sort_keys=True))
        else:
            print("ok        plan %s is the one %s approved at %s (%s)"
                  % (plan["plan_sha256"][:12], approval["approved_by"],
                     approval["approved_at"], approval["scope"]))
        return 0

    if args.command == "release":
        try:
            plan = run_plan.load(args.plan)
        except run_plan.PlanError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        approval = run_evidence.load_approval(plan["plan_sha256"], args.plan_dir) or {}
        attempt = run_evidence.attempt_for(approval.get("approval_sha256"),
                                           plan["plan_sha256"], args.plan_dir)
        mandate = {
            "approval": approval,
            "plan_sha256": plan["plan_sha256"],
            "reservation": run_evidence.claim_path(plan, approval, args.plan_dir),
            "attempt": attempt,
            "attempt_id": (attempt or {}).get("attempt_id"),
        }
        try:
            if args.by:
                print("note: --by is not the actor. The release is recorded against the "
                      "operator identity the run is under (%s)." % run_evidence.OPERATOR_ENV,
                      file=sys.stderr)
            outcome = run_evidence.release(mandate, reason=args.reason,
                                           directory=args.plan_dir)
        except run_evidence.EvidenceError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        lock = run_evidence.release_run_lock(directory=args.plan_dir)
        if args.json:
            print(json.dumps({"released": outcome["released"], "lock": lock,
                              "attempt": outcome["attempt"]}, indent=2))
        else:
            if outcome["released"]:
                print("released  %s" % ", ".join(outcome["released"]))
            else:
                print("no claim is held for plan %s" % plan["plan_sha256"][:12])
            if lock:
                print("released  %s" % ", ".join(lock))
            recorded = outcome.get("attempt") or {}
            print("recorded  %s: %s (%s)" % (recorded.get("attempt_id"), recorded.get("state"),
                                             recorded.get("reason")))
            print("the approval stays spent: the next measurement needs a new approval")
        return 0

    if args.command == "check":
        try:
            plan = run_plan.load(args.plan)
        except run_plan.PlanError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        findings = run_evidence.chain(plan, directory=args.plan_dir)
        if args.json:
            print(json.dumps({"findings": findings}, indent=2, sort_keys=True))
        elif findings:
            for finding in findings:
                print("FINDING  %-24s %s" % (finding["code"], finding["detail"]))
        else:
            print("ok        every published report has a receipt that matches it")
        return 1 if findings else 0

    if args.command == "actuals":
        try:
            plan = run_plan.load(args.plan)
        except run_plan.PlanError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        records = run_evidence.actuals(plan["plan_sha256"], directory=args.plan_dir)
        if args.json:
            print(json.dumps(records, indent=2, sort_keys=True))
            return 0
        if not records:
            print("no execution record for plan %s" % plan["plan_sha256"][:12])
            return 0
        for record in records:
            print("%s  %-24s %s" % (record.get("run_id"), record.get("state"),
                                    (record.get("reason") or {}).get("code")))
            print("    %s" % record.get("resume"))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
