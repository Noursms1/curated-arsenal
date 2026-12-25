#!/usr/bin/env python3
"""Measure every control in both directions, and write the report honestly.

    python3 scripts/benchmark.py            # measure, print the aggregate
    python3 scripts/benchmark.py --write    # measure and write docs/BENCHMARK.md

A positive fixture proves a check can fire. Only the negative one shows it does not
fire on everything, and a false-positive rate is measured from that side alone.

Four states per side, never merged:

  true positive   fired on the fixture built to be found
  false negative  stayed silent on it
  true negative   stayed silent on the fixture with the condition absent
  false positive  fired on it anyway

and three that are not classifications at all: a tool that crashed, a tool that
answered `not_checked`, and a tool with only one fixture. The first is a test-run
failure, the second is `cannot_determine`, the third has no rate to compute.

Zero false positives in n samples is reported as "zero errors in n samples". With n
negatives and no errors the 95% upper bound on the error rate is about 3/n, which is
stated beside the number rather than left for a reader to assume zero.

A report is published from an approved plan or not at all. `--write` needs `--plan`, and
that plan is the one a person approved (`scripts/run_plan.py`): the executor recomputes
its hash and compares it with the approval before it measures anything, and after the
run it compares what happened with what the plan said - the code hashes, the fixtures,
the sample accounting, the request count, the network mode - before a byte reaches
`docs/BENCHMARK.md`. The execution record (`engine.run_evidence`) is written first, and
the rendered report is moved into place only from a run that ended `completed`.
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import controls, net_guard, runner, run_plan  # noqa: E402
from engine.tool_matrix import rows as _matrix_rows  # noqa: E402

TOOLS_JSON = os.path.join(ROOT, "data", "tools.json")
MATRIX = os.path.join(ROOT, "docs", "TOOL-MATRIX.md")
REPORT = os.path.join(ROOT, "docs", "BENCHMARK.md")
DATASET = run_plan.BENCHMARK_DATASET  # bumped when a fixture is added or changed

TP, FN, TN, FP = "true positive", "false negative", "true negative", "false positive"
FAILED = "test run failure"
CANNOT = "cannot_determine"
ONE_SIDED = "one side only"
STATUSES = ("green", "no proof", "works, no finding", "broken", "unmeasured", "cannot_determine")


def matrix_rows():
    """Kept as a name here because callers and tests reach for it; the parser is in
    `engine.tool_matrix`, where the run plan can reach it too."""
    return _matrix_rows()


def versions():
    with open(TOOLS_JSON, encoding="utf-8") as handle:
        tools = json.load(handle)["tools"]
    return {tool["id"]: tool.get("version") or "?" for tool in tools}


def _refusals(run) -> list:
    """The connections the guard refused for this sample, as the guard recorded them.

    Read from the child's own guard log - verdict, cause and words - and never from the
    sample's reason text or from a flag a writer could set. A tool, or this file, saying a
    connection was refused is a claim; the guard's record of the attempt is the measurement.
    """
    entries = run.get("guard")
    if not isinstance(entries, list):
        return []
    return [{"host": entry.get("host"), "port": entry.get("port"),
             "claimed_host": entry.get("claimed_host"),
             "cause": entry.get("cause"), "reason": entry.get("reason")}
            for entry in entries
            if isinstance(entry, dict) and entry.get("verdict") == "refused"]


def samples_from(results):
    """Every sample the run accounted for, with the state it ended in.

    The six states are carried through as they are. Nothing here maps a state onto a
    verdict: `cannot_determine` is not a silence and `test run failure` is not a miss,
    and the plan's denominators are checked against these samples, not against the
    classifications.
    """
    samples = []
    for tool_id in sorted(results):
        entry = results[tool_id]
        if entry.get("positive_state"):
            samples.append({"tool": tool_id, "side": "positive",
                            "state": entry["positive_state"],
                            "connections": entry.get("positive_connections"),
                            "refusals": entry.get("positive_refusals") or [],
                            "detail": entry.get("positive_reason") or ""})
        for index, state in enumerate(entry.get("negative_states") or ()):
            counts = entry.get("negative_connections") or []
            refusals = entry.get("negative_refusals") or []
            samples.append({"tool": tool_id, "side": "negative", "state": state,
                            "connections": counts[index] if index < len(counts) else None,
                            "refusals": refusals[index] if index < len(refusals) else [],
                            "detail": entry.get("negative_reason") or ""})
    return samples


def plan_scope(plan):
    """The hosts a plan authorises, as the runner wants them: [] refuses every connection."""
    network = (plan or {}).get("network") or {}
    if network.get("mode") == "disabled":
        return []
    return [str(host) for host in network.get("scope") or []]


def plan_expected_hosts(plan):
    """The hosts a plan declares its own fixtures reach, for naming a refusal.

    Read from the plan rather than from the fixtures at run time: the value that decides how
    a refusal is read is one the approval covered, and it is in the hash.
    """
    network = (plan or {}).get("network") or {}
    return [str(host) for host in network.get("expected_hosts") or []]


def blocked_before_work(plan, reason, path=REPORT, root=None, directory=None):
    """Record a run that could not start, and publish nothing.

    The record is written first, because a blocked run is a fact about the plan and the
    tree rather than an absence: the next reader has to see which input was missing and
    what would resume it, not an empty run directory.
    """
    from engine import run_evidence

    base = os.path.abspath(root or ROOT)
    recorded = os.path.relpath(path, base).replace(os.sep, "/") if os.path.isabs(path) else path
    approval = run_evidence.load_approval(plan["plan_sha256"], directory) or {}
    return run_evidence.record(plan, {"approval": approval}, samples=[], requests=0,
                               writes=[{"path": recorded}],
                               stopped={"code": getattr(reason, "code", "input_missing"),
                                        "detail": getattr(reason, "detail", str(reason))},
                               root=base, directory=directory)


def _append_provenance(path, provenance):
    """The chain from the number a reader reads to the records that produced it."""
    lines = ["\n## Published under\n\n",
             "| field | value |\n| --- | --- |\n",
             "| plan | `%s` |\n" % provenance["plan_sha256"],
             "| execution record | `%s`, sha256 `%s` |\n"
             % (provenance["run_id"], provenance["actual_sha256"]),
             "| code commit | `%s` |\n" % provenance["code_commit"],
             "| fixture set | `%s` |\n" % provenance["fixture_set_hash"],
             "\nThe plan and the record are committed under `%s`. The approval is not: it "
             "carries a person's words, and the record pins its hash.\n"
             % provenance["published_under"]]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("".join(lines))


def publish_run(results, plan_path, path=REPORT, destination=None, timeout=45, root=None,
                directory=None, resume_from=None, decision=None, decision_by=None,
                tree_before=None, stopped=None, evidence_root=None, temp_files=None,
                mandate=None):
    """Publish a measured run, but only from a plan the run matched.

    The order is the point, and it is the order the contract states: the plan and the
    mandate are checked before the report is rendered, the execution record is written
    with the publication `pending`, the report is rendered into the run's own directory,
    the plan and the record are committed beside the report, and only then is the report
    moved into place and a receipt written. Any state but `completed` leaves
    `docs/BENCHMARK.md` byte for byte as it was.

    `mandate` is the authorisation the run already holds, when it holds one. A one-run
    approval is claimed by the first authorise() that takes it, so a command that
    authorised before it measured must hand that mandate here: a second authorise() in the
    same process finds its own claim and refuses the run it just made. The claim is taken
    once, by the run that owns it.
    """
    from engine import run_evidence

    base = os.path.abspath(root or ROOT)
    evidence = os.path.abspath(evidence_root or base)
    destination = destination or path
    recorded = os.path.relpath(path, base).replace(os.sep, "/") if os.path.isabs(path) else path
    plan = run_plan.load(plan_path, root=base)

    previous = None
    # `mandate` is the caller's when it holds one: it is a parameter, never reset here, or the
    # run's own claim would be forgotten and taken a second time.
    if resume_from:
        previous = run_evidence.find_actual(plan["plan_sha256"], resume_from, directory)
        if previous is None:
            raise run_evidence.EvidenceError(
                "no_such_run", "there is no execution record %s for plan %s"
                % (resume_from, plan["plan_sha256"][:12]))
    elif mandate is None:
        # Nothing was authorised before this call, so this is where the claim is taken.
        mandate = run_evidence.authorise(plan, directory=directory)
    else:
        # The mandate is checked as what it is: a hash over the approval, the plan, the claim
        # and the attempt. A mandate edited, taken for another plan, or naming a claim that
        # was given back is refused here, before anything is written.
        run_evidence.verify_mandate(plan, mandate, directory)

    samples = samples_from(results)
    run_id = run_evidence.new_run_id()
    # The run id exists before the write list does: two of the record's paths carry it, and
    # a permission that cannot name the file the run writes is not a permission to write it.
    permitted = run_plan.permitted_paths(plan, run_id)
    # Selected by kind, not by position: the write list is a set of permissions, and a run
    # that assumed an order would write the plan where the record goes the first time the
    # list grew.
    by_kind = {}
    for entry, path_ in zip(plan.get("writes") or [], permitted):
        by_kind.setdefault(str((entry or {}).get("kind") or ""), path_)
    published_under = os.path.dirname(by_kind.get("report", ""))
    plan_copy = by_kind.get("plan", "")
    record_copy = by_kind.get("execution record", "")
    writes = [{"path": path_} for path_ in permitted]
    before = tree_before if tree_before is not None else run_plan.tree_snapshot(base)
    after = run_plan.tree_snapshot(base)
    tree = {
        "before_sha256": hashlib.sha256(run_plan.canonical(before).encode("utf-8")).hexdigest(),
        "after_sha256": hashlib.sha256(run_plan.canonical(after).encode("utf-8")).hexdigest(),
        "changed_outside_permitted": run_plan.snapshot_diff(
            before, after, permitted=[entry["path"] for entry in writes]),
    }
    judged = [entry.get("connections") for entry in results.values() if entry.get("sides")]
    connections = None if any(value is None for value in judged) else sum(judged)
    common = dict(samples=samples, requests=len(samples), connections=connections,
                  # The run passes what controls.remove_written_files() returned: what was
                  # written, what was removed, what would not go. A caller that says nothing
                  # leaves the record empty rather than claiming a cleanup it did not do.
                  temp_files=temp_files,
                  network_attempts=run_evidence.network_attempts(samples),
                  network_undeclared=run_evidence.undeclared_targets(samples),
                  writes=writes, tree=tree, stopped=stopped, root=base,
                  directory=directory, run_id=run_id)
    if previous is not None:
        decision_record = None
        if decision:
            decision_record = run_evidence.decide(plan, previous, decision,
                                                  decision_by or "", directory=directory)
        actual = run_evidence.resume(plan, previous, decision_record=decision_record, **common)
    else:
        actual = run_evidence.record(plan, mandate, **common)

    staging = os.path.join(run_plan.directory_for(plan["plan_sha256"], directory),
                           "pending-%s.md" % run_id)
    os.makedirs(os.path.dirname(staging), exist_ok=True)
    write_report(results, path=staging, timeout=timeout, previous_from=path)
    with open(staging, encoding="utf-8") as handle:
        findings = run_evidence.scan_for_secrets(handle.read())
    if findings:
        # The rendered report carries a credential-shaped value. The run is refused and
        # nothing is redacted: a redaction that runs after publication is the same secret
        # with a cleaner log.
        raise run_evidence.EvidenceError(
            "secret_value_found",
            "the rendered report contains %s. Nothing was published" % ", ".join(findings))

    record_path = os.path.join(run_plan.directory_for(plan["plan_sha256"], directory),
                               "actual-%s.json" % run_id)
    _append_provenance(staging, {
        "plan_sha256": plan["plan_sha256"],
        "run_id": run_id,
        "actual_sha256": (run_plan.file_hash(record_path)
                          if os.path.isfile(record_path) else ""),
        "code_commit": plan["code_commit"],
        "fixture_set_hash": plan["fixture_set_hash"],
        "published_under": published_under,
    })

    if actual["state"] == run_evidence.COMPLETED:
        # The evidence goes in beside the number: a reader in a month has the plan and the
        # record in the same commit as the table, not a hash pointing at a laptop.
        for relative, document in ((plan_copy, plan), (record_copy, actual)):
            if not relative:
                continue
            target = os.path.join(evidence, relative)
            payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
            if relative == plan_copy and os.path.isfile(target):
                # The approval is bound to the plan's hash, so the copy written beside the
                # record has to be the same bytes. Overwriting it with anything else replaces
                # the artifact the decision was taken on.
                with open(target, encoding="utf-8") as handle:
                    if handle.read() != payload:
                        detail = ("%s is not byte-identical to the approved plan, so writing "
                                  "this run's copy would replace the artifact the approval "
                                  "names" % relative)
                        # A publication failure is recorded on the attempt, which stays
                        # measured: publishing again is allowed, measuring again is not.
                        run_evidence.record_publication_failure(
                            (mandate or {}).get("attempt"), "plan_copy_changed", detail,
                            directory=directory, run_state=actual.get("state"))
                        raise run_evidence.EvidenceError("plan_copy_changed", detail)
            os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(payload)

    try:
        receipt = run_evidence.publish(plan, actual, staging, recorded,
                                       destination=destination, root=base, directory=directory,
                                       mandate=mandate)
    except run_evidence.EvidenceError as exc:
        if exc.code in run_evidence.PUBLICATION_ONLY_CODES:
            run_evidence.record_publication_failure((mandate or {}).get("attempt"), exc.code,
                                                    exc.detail, directory=directory,
                                                    run_state=actual.get("state"))
        raise
    return {"plan": plan, "approval": (mandate or {}).get("approval") or {}, "actual": actual,
            "written": receipt}


def run_one(tool_id, target, timeout, scope_hosts=None, expected_hosts=None,
            scope_list_name=None):
    """One tool, one fixture: the classification, or the reason there is none.

    Every result carries the connections this sample's own guard judged and the ones it
    refused, so the run reads the refusal from the party that decided it.
    """
    script = os.path.join(ROOT, "data", "scripts", "%s.py" % tool_id)
    if not os.path.isfile(script):
        return {"state": FAILED, "reason": "the script is not in this deployment",
                "connections": None, "refusals": []}
    argv = controls.SPECIAL_ARGV.get(tool_id)
    argv = argv(target) if callable(argv) else [target]
    try:
        run = runner.run_tool(script, argv, timeout=timeout, scope_hosts=scope_hosts,
                              scope_list_name=scope_list_name or net_guard.PLAN_LIST,
                              expected_hosts=expected_hosts)
    except Exception as exc:  # noqa: BLE001 - a tool that cannot be started is a failure, not a verdict
        return {"state": FAILED, "reason": "the run raised %s: %s" % (type(exc).__name__, exc),
                "connections": None, "refusals": []}
    guard = {"connections": run.get("connections"), "refusals": _refusals(run)}
    text = (run.get("stdout") or "").strip()
    try:
        payload = json.loads(text) if text else None
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        return dict(guard, state=FAILED,
                    reason="no JSON report (exit %s, stderr %r)"
                          % (run.get("exit_code"), (run.get("stderr") or "")[-100:]))
    if str(payload.get("status") or "") == "not_checked":
        diagnostics = payload.get("diagnostics") or [{}]
        return dict(guard, state=CANNOT,
                    reason=payload.get("error") or (diagnostics[0] or {}).get("message")
                          or "the tool reported not_checked")
    fired = bool(payload.get("findings"))
    # A tool whose work is not a finding is judged on what it returned, by the same
    # function the control uses: the list an extractor produced, or a marker that its
    # fixture does not contain. Two judgements of one run is how a benchmark and a
    # control end up disagreeing about what passing means.
    verdict = controls.judge(tool_id, text)
    return dict(guard, state="reported", fired=verdict["found"],
                findings=len(payload.get("findings") or []),
                judged_by=verdict["judged_by"])


class BudgetExceeded(Exception):
    """The schedule asked for more invocations than the plan authorised."""

    def __init__(self, detail, results=None):
        super().__init__(detail)
        self.detail = detail
        self.results = results or {}


def measure(timeout=45, scope_hosts=None, expected_hosts=None, budget=None,
            scope_list_name=None):
    """Every scheduled control, both sides, under the scope the plan authorises.

    `scope_hosts` is passed to the runner, which installs the scope guard in the child.
    A plan whose network mode is `local_only` reaches the fixture server and nothing
    else; `disabled` is an empty list, which refuses every connection rather than
    granting every one.

    `expected_hosts` is the set the plan declares its own fixtures reach. It is passed to the
    same guard so a refusal can say which of two refusals it was, and it never widens the
    scope.

    `budget` is the number of tool invocations the plan expects. The run stops before the
    invocation that would exceed it, rather than pausing after the requests have gone out:
    a request that was not authorised cannot be undone by a decision afterwards.
    """
    rows = matrix_rows()
    ver = versions()
    results = {}
    invocations = 0
    for tool_id, status in sorted(rows.items()):
        positive = controls.url_for(tool_id)
        negatives = controls.negatives_for(tool_id)
        if not positive:
            results[tool_id] = {"status": status, "version": ver.get(tool_id, "?"),
                                "sides": 0, "state": ONE_SIDED,
                                "reason": "no fixture is declared for this tool"}
            continue
        entry = {"status": status, "version": ver.get(tool_id, "?"),
                 "positive": positive, "negatives": negatives,
                 "sides": 2 if negatives else 1}
        # Every connection the child's guard judged, summed over this tool's samples. None
        # when a child wrote no log: a missing count must not read as zero.
        judged = []
        if budget is not None and invocations >= budget:
            raise BudgetExceeded(
                "the plan authorised %d tool invocations and the schedule has more: the run "
                "stopped before the next one" % budget, results)
        invocations += 1
        pos = run_one(tool_id, positive, timeout, scope_hosts=scope_hosts,
                      scope_list_name=scope_list_name,
                      expected_hosts=expected_hosts)
        judged.append(pos.get("connections"))
        entry["positive_connections"] = pos.get("connections")
        entry["positive_refusals"] = pos.get("refusals") or []
        if pos["state"] == "reported":
            entry["positive_state"] = TP if pos["fired"] else FN
            entry["positive_findings"] = pos["findings"]
        else:
            entry["positive_state"] = pos["state"]
            entry["positive_reason"] = pos.get("reason")
        # Every negative is a sample: two twins are two chances to be wrong, and a
        # rate needs samples rather than a verdict per tool.
        entry["negative_states"] = []
        for negative in negatives:
            if budget is not None and invocations >= budget:
                raise BudgetExceeded(
                    "the plan authorised %d tool invocations and the schedule has more: the run "
                    "stopped before the next one" % budget, results)
            invocations += 1
            neg = run_one(tool_id, negative, timeout, scope_hosts=scope_hosts,
                          scope_list_name=scope_list_name,
                          expected_hosts=expected_hosts)
            judged.append(neg.get("connections"))
            entry.setdefault("negative_connections", []).append(neg.get("connections"))
            entry.setdefault("negative_refusals", []).append(neg.get("refusals") or [])
            if neg["state"] == "reported":
                entry["negative_states"].append(FP if neg["fired"] else TN)
            else:
                entry["negative_states"].append(neg["state"])
                entry.setdefault("negative_reason", neg.get("reason"))
        entry["connections"] = (None if any(value is None for value in judged)
                               else sum(judged))
        if entry["negative_states"]:
            fired = [state for state in entry["negative_states"] if state == FP]
            entry["negative_state"] = fired[0] if fired else entry["negative_states"][0]
        results[tool_id] = entry
    return results


def summarise(results):
    counts = {key: 0 for key in (TP, FN, TN, FP, FAILED, CANNOT, ONE_SIDED)}
    for entry in results.values():
        state = entry.get("positive_state")
        if state in counts:
            counts[state] += 1
        for state in entry.get("negative_states") or ():
            if state in counts:
                counts[state] += 1
    return counts


def upper_bound(errors, samples):
    """The 95% upper bound on an error rate from a count, by the rule of three."""
    if not samples:
        return None
    if errors == 0:
        return 3.0 / samples
    return min(1.0, (errors + 1.8) / samples)


def fence_for(text, marker="`"):
    """A fence longer than any backtick run inside `text`.

    A quoted document that carries its own code blocks cannot be fenced with three
    backticks: the quote's fences close the outer one and the rest of the quote reads as
    prose, which is how docs/BENCHMARK.md came to hold three runs at once.
    """
    longest = 0
    run = 0
    for char in text or "":
        run = run + 1 if char == marker else 0
        longest = max(longest, run)
    return marker * max(3, longest + 1)


def write_report(results, path=REPORT, superseded_reason=None, timeout=45, dataset=None,
                 previous_from=None):
    # The report being replaced is read from the document it will replace, not from
    # wherever this one is being rendered: a publication renders into the run's own
    # directory first, and a "superseded" section that reads the staging file would be
    # empty exactly when it matters.
    previous_source = previous_from or path
    counts = summarise(results)
    previous_text = ""
    if os.path.isfile(previous_source):
        previous_text = open(previous_source, encoding="utf-8").read().strip()
    commit = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip() or "unknown"
    date = datetime.date.today().isoformat()
    two_sided = [t for t, e in results.items() if e.get("sides") == 2]
    one_sided = [t for t, e in results.items() if e.get("sides") == 1]
    none = [t for t, e in results.items() if e.get("sides") == 0]
    tp, fn, tn, fp = counts[TP], counts[FN], counts[TN], counts[FP]
    # The denominators are the fixtures that actually ran, by side, not the ones that came back
    # with a classification. `tp + fn` counts only the positives the tool answered, so every
    # cannot_determine and every crash used to leave the denominator and raise the rate: at
    # 1b29c30 that hid 5 of 35 samples. A sample that could not be answered is a sample, and it
    # belongs in the number the product quotes.
    positives_run = sum(1 for entry in results.values() if entry.get("positive_state"))
    negatives_run = sum(len(entry.get("negative_states") or ()) for entry in results.values())
    samples_run = positives_run + negatives_run
    classified_positives = tp + fn
    classified_negatives = fp + tn
    excluded = counts[CANNOT] + counts[FAILED]
    # The six states are the whole space. If they do not add up to the fixtures that ran, a
    # sample has gone missing from the accounting, and a report written over a partial count is
    # the defect this guard exists to stop.
    accounted = tp + fn + tn + fp + counts[CANNOT] + counts[FAILED]
    if accounted != samples_run:
        raise ValueError(
            "the report does not account for every fixture that ran: %d states for %d samples "
            "(%d positives, %d negatives). A sample is missing from the table, so no report is "
            "written." % (accounted, samples_run, positives_run, negatives_run))
    # The dataset is bigger than the run. A control with a fixture that never ran is not a
    # false negative and not a false positive: it is absence of coverage, and it is counted
    # separately so no one number can stand for another.
    if dataset is None:
        total_positives = sum(1 for tool in controls.CONTROLS if controls.url_for(tool))
        total_negatives = sum(len(controls.negatives_for(tool)) for tool in controls.CONTROLS)
    else:
        total_positives = int(dataset["positives"])
        total_negatives = int(dataset["negatives"])
    dataset_total = total_positives + total_negatives
    completed = tp + fn + tn + fp + counts[CANNOT]
    run_errors = counts[FAILED]
    # Counted from the dataset against what the run actually executed, never as the
    # remainder of the identity it is supposed to check. A remainder always closes.
    never_ran = (total_positives - positives_run) + (total_negatives - negatives_run)
    never_ran_controls = [tool for tool in sorted(controls.CONTROLS)
                          if not results.get(tool, {}).get("positive_state")]
    if never_ran < 0:
        raise ValueError(
            "the run executed %d samples the dataset does not declare: %d positives and %d "
            "negatives ran against a declared %d and %d, so the report does not account for the "
            "dataset" % (-never_ran, positives_run, negatives_run, total_positives, total_negatives))
    if completed + run_errors + never_ran != dataset_total:
        raise ValueError(
            "the run does not account for the dataset: %d completed + %d run errors + %d never "
            "ran != %d samples" % (completed, run_errors, never_ran, dataset_total))
    coverage = (positives_run / total_positives) if total_positives else None
    floor = (tp / total_positives) if total_positives else None

    precision = (tp / (tp + fp)) if (tp + fp) else None
    recall = (tp / (tp + fn)) if (tp + fn) else None
    detection = (tp / positives_run) if positives_run else None
    fpr = (fp / (fp + tn)) if (fp + tn) else None
    bound = upper_bound(fp, negatives_run)

    L = ["# Benchmark: precision and recall on the controls\n\n"]
    L.append("| field | value |\n| --- | --- |\n")
    L.append("| project | `curated-arsenal` |\n")
    L.append("| commit | `%s` |\n" % commit)
    L.append("| measured | %s |\n" % date)
    L.append("| dataset | `%s` (the fixtures in `engine/controls.py`) |\n" % DATASET)
    L.append("| positives | %d |\n" % positives_run)
    L.append("| negatives | %d |\n" % negatives_run)
    L.append("| two-sided tools | %d |\n" % len(two_sided))
    L.append("| one-sided tools | %d |\n" % len(one_sided))
    L.append("| tools with no fixture | %d |\n\n" % len(none))
    if previous_text:
        L.append("## The measurement this replaces\n\n")
        L.append("The table below was published before this run and is **superseded**, not "
                 "deleted. %s It is kept verbatim so the movement between the two measurements "
                 "can be read, which is the whole point of taking a baseline before a fix rather "
                 "than after it.\n\n"
                 % (superseded_reason or
                    "Its denominators were computed over the samples the tools answered, so every "
                    "`cannot_determine` and every crash left the number that was quoted as the "
                    "detection rate."))
        fence = fence_for(previous_text)
        L.append("%smarkdown\n%s\n%s\n\n" % (fence, previous_text, fence))
    L.append("## Aggregate\n\n")
    L.append("Every fixture that ran is in this table, including the ones the tool could not "
             "answer. The denominator of each row is stated with it, so the arithmetic closes on "
             "the face of the report.\n\n")
    L.append("| state | count | denominator |\n| --- | --- | --- |\n")
    L.append("| true positives | %d | %d positives run |\n" % (tp, positives_run))
    L.append("| false negatives | %d | %d positives run |\n" % (fn, positives_run))
    L.append("| true negatives | %d | %d negatives run |\n" % (tn, negatives_run))
    L.append("| false positives | %d | %d negatives run |\n" % (fp, negatives_run))
    L.append("| cannot_determine | %d | %d samples run |\n" % (counts[CANNOT], samples_run))
    L.append("| test run failures | %d | %d samples run |\n" % (counts[FAILED], samples_run))
    L.append("| **samples run** | **%d** | **%d positives + %d negatives** |\n\n"
             % (samples_run, positives_run, negatives_run))
    L.append("| rate | value | of which samples |\n| --- | --- | --- |\n")
    L.append("| detection, every positive run | %s | %d |\n"
             % ("%.1f%%" % (100.0 * detection) if detection is not None else "not computable",
                positives_run))
    L.append("| recall, of classified samples | %s | %d of %d, %d excluded |\n"
             % ("%.3f" % recall if recall is not None else "not computable",
                classified_positives, positives_run, positives_run - classified_positives))
    L.append("| precision, of classified samples | %s | %d of %d, %d excluded |\n"
             % ("%.3f" % precision if precision is not None else "not computable",
                tp + fp, samples_run, excluded))
    L.append("| false positive rate, of classified negatives | %s | %d of %d, %d excluded |\n\n"
             % ("%.1f%%" % (100.0 * fpr) if fpr is not None else "not computable",
                classified_negatives, negatives_run, negatives_run - classified_negatives))
    L.append("## Coverage, conditional recall, and the floor\n\n")
    L.append("One number cannot carry all three of these. A fixture that never ran is absence of "
             "coverage, not a miss, and a rate computed over the positives that ran is not a rate "
             "over the dataset.\n\n")
    L.append("| number | value | what it is |\n| --- | --- | --- |\n")
    L.append("| coverage | %s | %d of the %d positive fixtures ran |\n"
             % ("%.1f%%" % (100.0 * coverage) if coverage is not None else "not computable",
                positives_run, total_positives))
    L.append("| conditional recall | %s | %d true positives of the %d positives that ran |\n"
             % ("%.1f%%" % (100.0 * (tp / positives_run)) if positives_run else "not computable",
                tp, positives_run))
    L.append("| floor over the dataset | %s | %d true positives of all %d positives, including "
             "the ones that never ran. A floor, not a recall |\n\n"
             % ("%.1f%%" % (100.0 * floor) if floor is not None else "not computable",
                tp, total_positives))
    L.append("## The identity this report has to close\n\n")
    L.append("| term | count |\n| --- | --- |\n")
    L.append("| completed: fired, stayed silent, or could not determine | %d |\n" % completed)
    L.append("| run errors | %d |\n" % run_errors)
    L.append("| never ran | %d |\n" % never_ran)
    L.append("| **dataset** | **%d** |\n\n" % dataset_total)
    L.append("%d + %d + %d = %d, the %d positives and %d negatives the dataset holds. If that "
             "identity did not close, this report would not have been written.\n\n"
             % (completed, run_errors, never_ran, dataset_total, total_positives, total_negatives))
    if bound is not None:
        L.append("**Zero errors in %d classified negatives is not a zero error rate.** The 95%% upper bound on "
                 "the error rate, by the rule of three, is **%.1f%%**. One negative per capability "
                 "cannot estimate that capability's own rate, so no per-capability rate is claimed "
                 "below.\n\n" % (classified_negatives, 100.0 * bound))
    L.append("## Per tool\n\n| tool | version | matrix status | sides | positive | negative | notes |\n")
    L.append("| --- | --- | --- | --- | --- | --- | --- |\n")
    for tool_id in sorted(results):
        e = results[tool_id]
        notes = []
        if e.get("sides") == 0:
            notes.append(e.get("reason") or "no fixture")
        if e.get("positive_reason"):
            notes.append("positive: %s" % e["positive_reason"])
        if e.get("negative_reason"):
            notes.append("negative: %s" % e["negative_reason"])
        negatives = e.get("negative_states") or []
        negative_cell = ("%d of %d silent" % (negatives.count(TN), len(negatives))
                         if negatives else "-")
        L.append("| `%s` | %s | %s | %d | %s | %s | %s |\n" % (
            tool_id, e.get("version", "?"), e.get("status", "?"), len(negatives),
            e.get("positive_state", "-"), negative_cell,
            "; ".join(notes).replace("|", "/")[:220]))
    L.append("\n## What is not measured, and why\n\n")
    L.append("- **Precision and the false positive rate cover only the tools with a negative "
             "twin.** A tool with a positive fixture only, or none at all, has no silence to "
             "measure on a clean target, so no rate is computed for it. The per-tool table above "
             "says which side each tool has.\n")
    L.append("- **Per-capability rates are not claimed.** One negative per capability estimates "
             "nothing about that capability; the aggregate is the only number with enough samples "
             "to state a bound.\n")
    L.append("- **Detection is not proof.** A tool that fires on its positive fixture has detected "
             "the condition it was built for. Whether that condition is exploitable on a real "
             "target is a different measurement, and this report does not make it.\n")
    L.append("- **The fixtures are ours.** They are built to be found; a real target is not. Recall "
             "here is a floor on the tool's behaviour, not a prediction of its yield.\n\n")
    L.append("## Previous run\n\n")
    previous = None
    if os.path.isfile(previous_source):
        for line in open(previous_source, encoding="utf-8"):
            if line.startswith("| false positives |"):
                previous = line.strip()
                break
    if previous:
        L.append("The report this one replaced recorded: %s. It was measured on a different commit "
                 "and is not comparable row by row; the aggregate is what moves.\n\n" % previous)
    else:
        L.append("No previous run: this is the first measurement.\n\n")
    L.append("## What did not run, and why\n\n")
    if never_ran_controls:
        rows = matrix_rows()
        for tool in never_ran_controls:
            if tool not in rows:
                why = ("no row in `docs/TOOL-MATRIX.md`, so the run never schedules it; the "
                       "fixture exists and is never used")
            elif not controls.url_for(tool):
                why = "no positive fixture is declared for it"
            else:
                why = "the tool was scheduled but produced no result"
            L.append("- `%s`: %s.\n" % (tool, why))
        L.append("\nThese are absence of coverage. They are not false negatives, and the "
                 "conditional recall above does not count them.\n\n")
    else:
        L.append("Every control in the dataset ran.\n\n")
    L.append("## What this run was\n\n")
    L.append("| field | value |\n| --- | --- |\n")
    L.append("| commit | `%s` |\n" % commit)
    L.append("| commit full | `%s` |\n"
             % (subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"],
                               capture_output=True, text=True).stdout.strip() or "unknown"))
    L.append("| python | %s |\n" % platform.python_version())
    L.append("| platform | %s |\n" % platform.platform())
    L.append("| per-tool timeout | %d s |\n" % timeout)
    L.append("| dataset version | `%s` |\n\n" % DATASET)
    L.append("Fixture hashes, so a later run can be shown to have used the same inputs:\n\n")
    L.append("| control | fixture | sha256 |\n| --- | --- | --- |\n")
    for tool in sorted(controls.CONTROLS):
        target = controls.url_for(tool) or ""
        if os.path.isfile(target):
            digest = hashlib.sha256(open(target, "rb").read()).hexdigest()
            L.append("| `%s` | `%s` | `%s` |\n" % (tool, os.path.basename(target), digest))
        else:
            L.append("| `%s` | served: `%s` | not a file, no hash |\n" % (tool, target[:80]))
    L.append("\n## Reproduce\n\n```\n"
             "python3 scripts/run_plan.py plan benchmark --out /tmp/plan.json\n"
             "python3 scripts/run_plan.py approve /tmp/plan.json --by \"<who approved>\" "
             "--words \"<what they said>\"\n"
             "python3 scripts/benchmark.py --write --plan /tmp/plan.json\n```\n\n"
             "The first command writes a plan and prints its hash; the second records a "
             "decision a person made, against that hash; the third measures and publishes "
             "only if the run matches the plan. A report written without the plan is a "
             "measurement nobody approved, which is what this report replaces.\n\n")
    L.append("Each fixture is served from this process (`engine/controls.py`); nothing leaves the "
             "machine. A tool that needs a credential or a live service reports `cannot_determine` "
             "here for the same reason it does in `docs/TOOL-MATRIX.md`.\n")
    open(path, "w", encoding="utf-8").write("".join(L))
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write docs/BENCHMARK.md")
    parser.add_argument("--plan", help="the approved plan this run is held to; required "
                                       "with --write")
    parser.add_argument("--plan-dir", help="where plans and their records live "
                                           "(default: $ARSENAL_RUN_PLANS or .arsenal/runs)")
    parser.add_argument("--resume", metavar="RUN_ID",
                        help="continue the paused run with this id, as a new record")
    parser.add_argument("--decision", default="",
                        help="the decision a paused run resumes on, in the words it was taken in")
    parser.add_argument("--decision-by", dest="decision_by", default="",
                        help="who took that decision")
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args(argv)

    from engine import run_evidence

    plan = None
    mandate = None
    tree_before = None
    stopped = None
    if args.write:
        if not args.plan:
            print("refused: a published report needs an approved plan, and --plan is not given.\n"
                  "  python3 scripts/run_plan.py plan benchmark --out /tmp/plan.json\n"
                  "  python3 scripts/run_plan.py approve /tmp/plan.json --by \"<who>\"\n"
                  "  python3 scripts/benchmark.py --write --plan /tmp/plan.json\n"
                  "A measurement nobody approved is a measurement anyone can call the "
                  "current one.", file=sys.stderr)
            return 1
        plan = run_plan.load(args.plan)
        try:
            # One measurement at a time in this directory. A second run against the same
            # fixture server and the same temp directory produces failures that belong to
            # neither, so it does not start at all. Taken before authorise, so a run that is
            # refused by the lock consumes no approval.
            lock = run_evidence.acquire_run_lock(args.plan_dir)
        except run_evidence.EvidenceError as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        try:
            if args.resume:
                previous = run_evidence.find_actual(plan["plan_sha256"], args.resume,
                                                    args.plan_dir)
                if previous is None:
                    raise run_evidence.EvidenceError(
                        "no_such_run", "there is no execution record %s for this plan"
                        % args.resume)
                verdict = run_evidence.can_resume(
                    previous, inputs_changed=bool(run_evidence.preflight(plan, directory=args.plan_dir)))
                if not verdict["allowed"]:
                    raise run_evidence.EvidenceError("cannot_resume", verdict["why"])
            else:
                # Before a single request: the plan, the approval, the code, the fixtures,
                # the commit, the environment, the scope and the named secrets.
                mandate = run_evidence.authorise(plan, directory=args.plan_dir)
        except run_evidence.EvidenceError as exc:
            if not args.resume and exc.code in ("input_missing", "secret_missing"):
                actual = blocked_before_work(plan, exc, directory=args.plan_dir)
                print("refused: %s, so the run did not start. %s"
                      % (actual["reason"]["code"], actual["resume"]), file=sys.stderr)
                print("recorded as %s (%s)" % (actual["run_id"], actual["state"]),
                      file=sys.stderr)
                return 1
            print("refused: %s" % exc, file=sys.stderr)
            run_evidence.release_run_lock(lock)
            return 1
        tree_before = run_plan.tree_snapshot()
        # The plan pins the timeout; a run at a different one is a different run.
        timeout = int((plan.get("steps") or [{}])[0].get("timeout_s") or args.timeout)
    else:
        timeout = args.timeout

    try:
        results = measure(timeout=timeout, scope_hosts=plan_scope(plan) if plan else None,
                          expected_hosts=plan_expected_hosts(plan) if plan else None,
                          budget=(plan or {}).get("network", {}).get("expected_requests")
                          if plan else None)
    except BudgetExceeded as exc:
        results = exc.results
        stopped = {"code": "scope_exceeded", "detail": exc.detail}
        print("stopped: %s" % exc.detail, file=sys.stderr)
    print(json.dumps(summarise(results), indent=1))
    # The fixtures this run wrote outside the tree go now, and the record says how many went:
    # a temp file that outlives the run is an unnamed write nobody can audit afterwards.
    temp_files = controls.remove_written_files()
    if args.write:
        try:
            outcome = publish_run(results, args.plan, timeout=timeout,
                                  directory=args.plan_dir, resume_from=args.resume,
                                  decision=args.decision, decision_by=args.decision_by,
                                  tree_before=tree_before, stopped=stopped,
                                  temp_files=temp_files, mandate=mandate)
        except run_evidence.EvidenceError as exc:
            # Two permissions, two records. A refusal of the measurement ends the attempt; a
            # refusal of the publication is kept on an attempt that stays measured, because
            # publishing again on the same measurement is allowed and measuring again is not.
            attempt = (mandate or {}).get("attempt")
            if exc.code not in run_evidence.PUBLICATION_ONLY_CODES:
                # The publication step records its own failures, on an attempt that stays
                # measured. A refusal of the measurement ends the attempt here.
                run_evidence.finish_attempt(attempt, "refused",
                                            "%s: %s" % (exc.code, exc.detail),
                                            directory=args.plan_dir)
            print("refused: %s" % exc, file=sys.stderr)
            print("nothing was written to %s" % REPORT, file=sys.stderr)
            if args.write:
                run_evidence.release_run_lock(lock)
            return 1
        print("wrote %s (%s, run %s)" % (REPORT, outcome["written"]["published_sha256"][:12],
                                         outcome["actual"]["run_id"]))
    if args.write:
        # The lock belongs to this run and to nothing else: it goes when the run ends,
        # published, refused or stopped.
        run_evidence.release_run_lock(lock)
    return 0


if __name__ == "__main__":
    sys.exit(main())
