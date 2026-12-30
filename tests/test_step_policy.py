# -*- coding: utf-8 -*-
"""A step's citation: the sentence that governs it, the verdict, and the inputs behind it.

The case that produced this: a hunt agent ran four programs before reading their
automation sentences, and one of them says "DO NOT use automated tools or scanners.
Reports as such will be closed as N/A." Ten requests went out before anyone read it.
So the tests here are about the two directions of that failure - a forbidden step that
must stop with its sentence, and a permitting step that must run with its sentence and
the conditions that bind it - and about the one rule that keeps a citation honest: a
verdict is per program, per version of the policy, and never inherited.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pytest

from engine import policy_read, step_policy, step_state

VIMEO = open(os.path.join(ROOT, "data", "policies", "vimeo.md"), encoding="utf-8").read()
AMAZON = open(os.path.join(ROOT, "data", "policies", "amazonvrp.md"), encoding="utf-8").read()
COINBASE = open(os.path.join(ROOT, "data", "policies", "coinbase.md"), encoding="utf-8").read()


def read(handle, text):
    return policy_read.PolicyRead(program=handle, text=text, source="data/policies/%s.md" % handle)


def test_a_forbidden_step_is_refused_with_the_sentence_that_governs_it():
    # What this proves is the reading and the refusal. The claim that no request goes
    # out belongs to tests/test_recon_policy_gate.py::
    # test_a_forbidden_program_gets_no_page_and_no_route_check, which stubs every fetch
    # and runs the whole chain; this test would pass with a network under it.
    reading = read("vimeo", VIMEO).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="vimeo.com", program="vimeo"))
    assert reading["verdict"] == step_policy.VERDICT_FORBIDDEN
    assert "DO NOT use automated tools or scanners" in reading["quote"]
    assert "closed as N/A" in reading["quote"]
    allowed = step_policy.may_run(reading)
    assert allowed["run"] is False
    assert "DO NOT use automated tools" in allowed["reason"]


def test_a_permitting_step_runs_and_carries_the_conditions_that_bind_it():
    reading = read("amazonvrp", AMAZON).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="amazon.com", program="amazonvrp"))
    assert reading["verdict"] == step_policy.VERDICT_PERMITTED
    assert "Limited usage of automated scanners/tools is allowed" in reading["quote"]
    assert step_policy.may_run(reading)["run"] is True
    # A permitted step that is capped at 5 requests per second says so on the step.
    questions = [item["question"] for item in reading["conditions"]]
    assert "request_rate" in questions


def test_silence_is_not_a_permission_and_the_decision_is_the_users():
    reading = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase"))
    assert reading["verdict"] == step_policy.VERDICT_NOT_STATED
    assert reading["quote"] is None
    assert step_policy.may_run(reading)["run"] is False
    # A decision nobody signed is not an approval: it does not let the step run.
    unsigned = step_policy.decide(reading, choice="proceed")
    assert step_policy.may_run(unsigned)["run"] is False
    approved = step_policy.approve(reading, note="read the policy myself")
    assert step_policy.may_run(approved)["run"] is True
    assert approved["decision"]["made_by"] == "user"
    assert approved["decision"]["approval"] == "human"
    assert step_policy.ledger_entry(approved)["decision"]["choice"] == "proceed"


def test_an_approval_exists_only_for_a_step_the_policy_does_not_settle():
    forbidden = read("vimeo", VIMEO).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="vimeo.com", program="vimeo"))
    with pytest.raises(step_policy.StepError):
        step_policy.approve(forbidden)
    permitted = read("amazonvrp", AMAZON).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="amazon.com", program="amazonvrp"))
    with pytest.raises(step_policy.StepError):
        step_policy.approve(permitted)


def test_an_approval_is_the_persons_and_never_the_agents():
    reading = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase"))
    for who in ("agent", "automated", "system"):
        with pytest.raises(step_policy.StepError):
            step_policy.approve(reading, approver=who)


def test_an_approval_names_the_program_the_step_and_the_policy_version():
    reading = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase"))
    approved = step_policy.approve(reading)
    decision = approved["decision"]
    assert decision["program"] == "coinbase"
    # The question is part of the act: the step id names the tool, not what was asked.
    assert decision["step"] == {"kind": "tool_run", "id": "dns_enum",
                                "tool": "dns_enum", "target": "coinbase.com",
                                "question": "automated_testing"}
    assert decision["policy_version"]["sha256"] == reading["policy"]["policy_sha256"]
    assert decision["at"]


def test_an_approval_does_not_carry_to_another_step_or_a_newer_policy():
    reading = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase"))
    approved = step_policy.approve(reading)
    assert step_policy.approval_carries(approved["decision"], reading) is True

    other_step = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="port_scan", tool="port_scan",
        target="coinbase.com", program="coinbase"))
    assert step_policy.approval_carries(approved["decision"], other_step) is False

    # The same step, after the policy moved: the approval is not a standing grant.
    # The policy moved and still does not address automation: same verdict, new
    # version, so the approval has to be pressed again.
    moved = read("coinbase", COINBASE + "\n\nPlease report one issue per report.")
    same_step_new_policy = moved.step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase"))
    assert step_policy.approval_carries(approved["decision"],
                                        same_step_new_policy) is False
    carried = dict(same_step_new_policy, decision=approved["decision"])
    assert step_policy.may_run(carried)["run"] is False


def test_a_verdict_is_never_inherited_from_another_program():
    vimeo = read("vimeo", VIMEO)
    step = step_policy.step(kind=step_policy.STEP_TOOL_RUN, tool="dns_enum",
                            target="amazon.com", program="amazonvrp")
    with pytest.raises(step_policy.StepError):
        vimeo.step(step)


def test_a_changed_policy_is_a_different_version_and_a_recomputed_verdict():
    before = read("acme", "Automated scanning is permitted on the staging hosts.")
    after = read("acme", "DO NOT use automated tools or scanners.")
    assert before.snapshot()["policy_sha256"] != after.snapshot()["policy_sha256"]
    assert before.matches(after.snapshot()) is False
    assert before.step(step_policy.step(kind=step_policy.STEP_TOOL_RUN, tool="dns_enum",
                                        program="acme"))["verdict"] == step_policy.VERDICT_PERMITTED
    assert after.step(step_policy.step(kind=step_policy.STEP_TOOL_RUN, tool="dns_enum",
                                       program="acme"))["verdict"] == step_policy.VERDICT_FORBIDDEN


def test_a_platform_policy_version_names_the_version_instead_of_the_hash():
    read_row = policy_read.PolicyRead(
        program="acme", text=AMAZON,
        versions=[{"id": "42", "created_at": "2026-12-20T09:00:00Z"}])
    version = read_row.snapshot()["policy_version"]
    assert version["kind"] == policy_read.VERSION_POLICY
    assert version["id"] == "42"
    assert version["created_at"] == "2026-12-20T09:00:00Z"


def test_an_unread_policy_is_not_a_permission():
    reading = policy_read.PolicyRead(program="acme", text=None, read_ok=False).step(
        step_policy.step(kind=step_policy.STEP_TOOL_RUN, tool="dns_enum", program="acme"))
    assert reading["verdict"] == step_policy.VERDICT_NOT_STATED
    assert reading["reason_code"] == "policy_unavailable"
    assert reading["inputs"]["policy"]["state"] == step_state.UNKNOWN
    assert step_policy.may_run(reading)["needs_approval"] is True


def test_the_six_inputs_each_carry_a_state_and_unknown_is_never_a_blank():
    panel = step_state.panel(policy=step_state.live({"id": "1"}, "the record read now"),
                             limits=step_state.unknown("the counter was not read"))
    assert list(panel["inputs"]) == list(step_state.INPUTS)
    assert panel["inputs"]["identification"]["state"] == step_state.NOT_APPLICABLE
    assert panel["unestablished"] == ["limits"]
    assert "the counter was not read" in step_state.note(panel)
    with pytest.raises(ValueError):
        step_state.unknown("")
    with pytest.raises(ValueError):
        step_state.cached({"id": "1"}, "an earlier read", None)


def test_the_ledger_entry_carries_the_quote_and_the_version_not_the_policy_text():
    reading = read("vimeo", VIMEO).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, tool="dns_enum", program="vimeo"))
    entry = step_policy.ledger_entry(reading)
    assert entry["verdict"] == step_policy.VERDICT_FORBIDDEN
    assert "DO NOT use automated tools" in entry["quote"]
    assert entry["policy"]["policy_sha256"]
    assert "text" not in entry["policy"]
    assert len(VIMEO) > 1000 and VIMEO not in str(entry)


def test_the_report_lists_every_step_with_its_sentence():
    entries = []
    for handle, text in (("vimeo", VIMEO), ("amazonvrp", AMAZON)):
        entries.append(step_policy.ledger_entry(read(handle, text).step(
            step_policy.step(kind=step_policy.STEP_TOOL_RUN, tool="dns_enum",
                             program=handle))))
    markdown = step_policy.report(entries)
    assert "2 step(s): 1 permitted, 1 forbidden" in markdown
    assert "DO NOT use automated tools or scanners" in markdown
    assert "Limited usage of automated scanners/tools is allowed" in markdown


def test_one_parse_serves_the_card_the_gate_and_the_step(monkeypatch):
    """The same text is parsed once per read, however many surfaces ask."""
    calls = {"brief": 0, "check": 0}
    from engine import program_brief, program_rules

    real_brief, real_check = program_brief.build, program_rules.check

    def counting_brief(*args, **kwargs):
        calls["brief"] += 1
        return real_brief(*args, **kwargs)

    def counting_check(*args, **kwargs):
        calls["check"] += 1
        return real_check(*args, **kwargs)

    monkeypatch.setattr(program_brief, "build", counting_brief)
    monkeypatch.setattr(program_rules, "check", counting_check)
    reader = read("amazonvrp", AMAZON)
    reader.card()
    reader.card()
    reader.verdict()
    reader.verdict()
    reader.step(step_policy.step(kind=step_policy.STEP_TOOL_RUN, tool="dns_enum",
                                 program="amazonvrp"))
    assert calls["brief"] == 1
    # One check per class of tool asked about, and the same class asked twice is one
    # check: the step's tool has its own class, and the panel asks for that class.
    from engine import program_rules as rules_module

    classes = {rules_module.CLASS_AUTOMATED, rules_module.tool_class("dns_enum")}
    assert calls["check"] == len(classes)


# -- sending a report is a step, and the program's conditions govern it -------------

CLOUDFLARE = open(os.path.join(ROOT, "data", "policies", "cloudflare.md"),
                  encoding="utf-8").read()


def submit(handle, text, report):
    return policy_read.PolicyRead(program=handle, text=text).step(step_policy.step(
        kind=step_policy.STEP_SUBMIT_REPORT, id="submit", program=handle,
        label="Send the report", report=report))


def test_a_report_with_no_proof_of_concept_is_not_sent():
    """The Dyson shape: a program that requires a PoC, and a report that has none."""
    reading = submit("cloudflare", CLOUDFLARE, {"title": "XSS", "summary": "reflected"})
    assert reading["verdict"] == step_policy.VERDICT_FORBIDDEN
    assert "working Proof of Concept is required" in reading["quote"]
    assert "No PoC, no bounty" in reading["quote"]
    allowed = step_policy.may_run(reading)
    assert allowed["run"] is False
    assert "working Proof of Concept is required" in allowed["reason"]
    unmet = [c["id"] for c in reading["conditions"] if c["satisfied"] is False]
    # The proof of concept is the condition that blocks it; a report with no reproduction
    # steps fails that condition too, and both are named rather than only the first.
    assert unmet[0] == "proof_of_concept"
    assert "reproducibility" in unmet


def test_the_same_report_with_a_proof_of_concept_is_asked_about_once():
    """Changed by the 24 Dec decision: a condition the evidence cannot answer asks once.

    The report now meets the conditions it can answer and still carries one the evidence
    cannot settle, so the verdict is `unsettled` rather than `permitted`: the send waits for
    the person, and their answer is what lets it go.
    """
    reading = submit("cloudflare", CLOUDFLARE, {
        "poc": "curl -i 'https://example.test/?q=<script>alert(1)</script>'",
        "reproduction_steps": ["open the search page", "send the payload"],
        "evidence": ["screenshot.png"],
    })
    assert reading["verdict"] == step_policy.VERDICT_UNSETTLED, reading
    # The quote is the first condition the evidence cannot answer, which on this policy is
    # not always the proof of concept: the point is that it is one of them, quoted.
    unanswerable = {c["quote"] for c in reading["conditions"] if c["satisfied"] is None}
    assert reading["quote"] in unanswerable, reading
    assert step_policy.may_run(reading)["run"] is False
    approved = step_policy.approve(reading, approver="nour", note="read the PoC myself")
    assert step_policy.may_run(approved)["run"] is True


def test_a_condition_the_report_cannot_answer_does_not_block_and_is_not_a_pass():
    reading = submit("cloudflare", CLOUDFLARE, {
        "poc": "curl", "reproduction_steps": ["open"], "evidence": ["s.png"]})
    unanswerable = [c for c in reading["conditions"] if c["satisfied"] is None]
    assert unanswerable, "a policy with conditions the report cannot answer says so"
    # Neither a refusal nor a pass: `unsettled`, which asks the person once.
    assert reading["verdict"] == step_policy.VERDICT_UNSETTLED
    assert reading["verdict"] != step_policy.VERDICT_FORBIDDEN
    assert reading["verdict"] != step_policy.VERDICT_PERMITTED


def test_a_policy_that_asks_for_a_poc_only_as_an_exception_is_still_quoted():
    """Vimeo's "unless you have a working proof of concept": a class, not a mandate.

    History, because this assertion has moved twice and both moves matter. My first reading
    called the phrase an exclusion and quoted nothing. The 13:41 direction made it a
    requirement on every report, which was wrong as given: it made a Vimeo report with no
    poc forbidden by a policy that never said that. The corrected form is here - the phrase
    is matched and quoted, marked class_scoped, and its satisfied is null because the class
    it conditions is not in the sentence, so it is not checkable rather than failed.
    """
    without = submit("vimeo", VIMEO, {"title": "XSS"})
    rows = {c["id"]: c for c in without["conditions"]}
    assert "proof_of_concept" in rows, without["conditions"]
    row = rows["proof_of_concept"]
    assert row["class_scoped"] is True, row
    assert row["satisfied"] is None, row
    assert "working proof of concept" in (row["quote"] or "").lower(), row
    assert without["verdict"] != step_policy.VERDICT_FORBIDDEN, without
    with_poc = submit("vimeo", VIMEO, {"title": "XSS", "poc": True})
    assert with_poc["verdict"] != step_policy.VERDICT_FORBIDDEN, with_poc
    quoted = {c["id"]: c for c in with_poc["conditions"]}["proof_of_concept"]["quote"] or ""
    assert "working proof of concept" in quoted.lower()


def test_a_forbidden_send_is_not_approvable():
    reading = submit("cloudflare", CLOUDFLARE, {"title": "XSS"})
    with pytest.raises(step_policy.StepError):
        step_policy.approve(reading)


def test_the_send_refuses_on_the_step_reading_not_on_a_second_gate():
    """One report, one verdict: the send consults the reading the panel showed."""
    from engine import hackerone_submit

    reading = submit("cloudflare", CLOUDFLARE, {"title": "XSS"})
    assert reading["verdict"] == step_policy.VERDICT_FORBIDDEN
    refusal = hackerone_submit.submission_refusal({"submission_step": reading})
    assert refusal is not None
    assert refusal["allowed"] is False
    assert "working Proof of Concept is required" in refusal["quote"]
    assert "proof_of_concept" in refusal["blocked"]
    # And a reading the person has approved is not refused by it.
    allowed = submit("cloudflare", CLOUDFLARE, {
        "poc": "curl", "reproduction_steps": ["open"], "evidence": ["s.png"]})
    assert allowed["verdict"] == step_policy.VERDICT_UNSETTLED
    approved = step_policy.approve(allowed, approver="nour")
    # The step reading carries, and the send is refused for the other question it asks:
    # the person's word on this report. Two questions, two refusals - the reading is not
    # re-decided here, and the report is not sent on the reading alone.
    carried = hackerone_submit.submission_refusal({"submission_step": approved})
    assert carried is not None
    assert "No approval is recorded for this report" in carried["reason"]
    approved_report = hackerone_submit.approval_for(
        {"submission_step": approved}, approved_by="nour", at="2026-12-30T08:00:00Z")
    assert hackerone_submit.submission_refusal(approved_report) is None


def test_a_condition_the_evidence_cannot_answer_is_unsettled_and_asks_once():
    """Not a pass and not a refusal: the policy settles it and the report cannot answer it.

    An unanswered condition that cleared would be the product saying yes to something it
    could not read; one that refused would be a false block on a report that fails nothing.
    """
    policy = ("# Submission\n\nLow-impact findings are accepted unless you have a working "
              "proof of concept.\n")
    reading = read("acme", policy).step(step_policy.step(
        kind=step_policy.STEP_SUBMIT_REPORT, id="submit_report:acme", target=None,
        program="acme", report={"poc": True}))
    assert reading["verdict"] == step_policy.VERDICT_UNSETTLED, reading
    assert reading["quote"], reading
    assert step_policy.may_run(reading)["run"] is False
    assert step_policy.may_run(reading)["needs_approval"] is True
    approved = step_policy.approve(reading, approver="nour", note="has a PoC")
    assert step_policy.may_run(approved)["run"] is True
    assert approved["decision"]["approval"] == "human"


def test_an_answer_is_bound_to_the_claim_and_the_policy_version_it_answered():
    """An ask-once answer covers one claim at one version, and expires when either moves.

    The boundary the program owner set: if the claim or the policy version changes while the
    answer is pending, the old answer is expired and cannot cover the new question. A citation
    that does not carry the version it was read against is not sufficient either.
    """
    base = submit("vimeo", VIMEO, {"title": "XSS"})
    assert base["verdict"] == step_policy.VERDICT_UNSETTLED, base
    approved = step_policy.approve(base, approver="nour", note="read the condition myself")
    # The same claim at the same version still carries.
    assert step_policy.approval_expiry(approved["decision"], base) is None
    assert step_policy.approval_carries(approved["decision"], base) is True
    assert step_policy.may_run(approved)["run"] is True

    # A different unanswered condition is a different question.
    unanswered = [c for c in base["conditions"] if c["satisfied"] is None]
    assert unanswered
    other_claim = dict(
        base,
        conditions=[dict(row, id="another_condition", quote="A different sentence.")
                    if row.get("satisfied") is None else row for row in base["conditions"]],
        quote="A different sentence.")
    assert step_policy.approval_expiry(approved["decision"], other_claim) == "claim_changed"
    stale = dict(other_claim, decision=approved["decision"])
    assert step_policy.may_run(stale)["run"] is False
    assert step_policy.may_run(stale)["approval_expired"] == "claim_changed"

    # A policy that has moved is a different question too.
    moved = dict(base, policy=dict(base["policy"],
                                  policy_version={"kind": "sha256", "sha256": "0" * 64}))
    assert step_policy.approval_expiry(approved["decision"], moved) == "policy_version_changed"
    # And a reading that carries no version cannot be covered by any answer.
    unversioned = dict(base, policy=dict(base["policy"], policy_version=None))
    assert step_policy.approval_expiry(approved["decision"], unversioned) == "policy_version_changed"


def test_an_approval_that_records_no_question_is_missing_not_changed():
    """A row from before the question was kept cannot cover a question, and says so.

    Named for what it is: the stored row has no question at all, so calling it
    `question_changed` would describe a comparison that never happened.
    """
    reading = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase"))
    approved = step_policy.approve(reading)
    decision = dict(approved["decision"])
    decision["step"] = {key: value for key, value in decision["step"].items()
                        if key != "question"}
    assert "question" not in decision["step"]
    assert step_policy.approval_expiry(decision, reading) == "approval_question_missing"
    assert step_policy.approval_carries(decision, reading) is False
    assert step_policy.may_run(dict(reading, decision=decision))["approval_expired"] == \
        "approval_question_missing"


def test_an_approval_for_a_recorded_other_question_is_changed():
    """The recorded question is there and differs: that is a change, not a gap."""
    reading = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase"))
    approved = step_policy.approve(reading)
    assert approved["decision"]["step"]["question"] == "automated_testing"
    other = read("coinbase", COINBASE).step(step_policy.step(
        kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
        target="coinbase.com", program="coinbase", question="request_rate"))
    assert step_policy.approval_expiry(approved["decision"], other) == "question_changed"
    assert step_policy.approval_carries(approved["decision"], other) is False


# -- an approval is one caller's consent, not a shared answer --------------


def _approval_ledger(tmp_path, *, approver_key="caller-a"):
    from engine import step_log
    from engine.access import FileStateStore

    store = FileStateStore(str(tmp_path / "steps.json"))
    version = {"kind": "sha256", "sha256": "a" * 64}
    step = {"kind": "tool_run", "id": "tool_run:crtsh", "target": "www.acme.test"}
    decision = {"approval": "human", "made_by": "user", "program": "acme", "step": step,
                "policy_version": version, "at": "2026-12-27T08:00:00Z",
                "approver_account": "cal_a"}
    if approver_key is not None:
        decision["approver_key"] = approver_key
    step_log.record_approval(decision, store=store)
    return step_log, store, step, version


def test_an_approval_does_not_travel_between_callers(tmp_path):
    """One caller's yes is not another caller's yes, however identical the step is."""
    step_log, store, step, version = _approval_ledger(tmp_path)

    mine = step_log.find_approval("acme", step, version, store=store, approver="caller-a")
    assert mine and mine.get("approver_key") == "caller-a"

    theirs = step_log.find_approval("acme", step, version, store=store, approver="caller-b")
    assert theirs is None, "another caller's approval answered this step"

    anonymous = step_log.find_approval("acme", step, version, store=store)
    assert anonymous is None, "an approval was found for a caller that was never named"


def test_an_approval_with_no_approver_approves_nothing_and_is_kept(tmp_path):
    """The migration case: the rows stay as history, and they consent to nothing."""
    step_log, store, step, version = _approval_ledger(tmp_path, approver_key=None)

    assert step_log.find_approval("acme", step, version, store=store,
                                  approver="caller-a") is None
    assert step_log.find_approval("acme", step, version, store=store,
                                  approver="caller-b") is None

    kept = step_log._load(store)["approvals"]
    assert len(kept) == 1 and kept[0]["program"] == "acme", kept
