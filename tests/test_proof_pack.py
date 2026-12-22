# -*- coding: utf-8 -*-
"""The proof pack's rules, as tests that can fail.

The product's claim is narrow and it is the whole product: a verdict is about the
evidence, it is computed from the tag on every critical link, and the customer's
own evidence never reaches `supported`. Each test here removes one of those and
expects the build to notice.

The three tamper tests at the end are the acceptance tests: swap the screenshot,
edit a timestamp in the log, delete the build hash from the run record. The
verdict has to fall on its own, with no reviewer in the loop, and the renderer has
to refuse `supported` while a critical link is the customer's unverified evidence.
"""
from __future__ import annotations

import json
import os
import shutil
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from engine import proof_pack  # noqa: E402

CASE_DIR = os.path.join(ROOT, "cases", "proof-pack-sample")


def _link(**kwargs):
    base = {"id": "L1", "kind": "manifest", "tag": proof_pack.RECOMPUTED,
            "source": "android_manifest_audit", "shows": "the component is exported"}
    base.update(kwargs)
    return proof_pack.link(**base)


def _claim(chain, **kwargs):
    base = {"id": "C-1", "statement": "any app can start the component",
            "chain": chain, "would_change": "nothing in the customer's evidence"}
    base.update(kwargs)
    return proof_pack.claim(**base)


# --------------------------------------------------------------------------
# The mapping, which is the product
# --------------------------------------------------------------------------

def test_a_claim_is_supported_only_when_every_critical_link_is_arsenals_own():
    """recomputed + observed is supported; the same chain with one supplied link is not.

    Enforced by `judge`: the verdict is the weakest tag in the chain, so adding
    the customer's evidence where Arsenal's own evidence was is what moves it.
    """
    strong = [_link(id="L1", tag=proof_pack.RECOMPUTED),
              _link(id="L2", tag=proof_pack.OBSERVED, source="a local run")]
    verdict = proof_pack.judge(_claim(["L1", "L2"]), strong)
    assert verdict["verdict"] == proof_pack.SUPPORTED, verdict

    weak = strong + [_link(id="L3", tag=proof_pack.CLIENT, source=None)]
    verdict = proof_pack.judge(_claim(["L1", "L2", "L3"]), weak)
    assert verdict["verdict"] == proof_pack.CANNOT_DETERMINE, verdict
    assert verdict["tag"] == proof_pack.CLIENT


def test_a_contradiction_decides_the_claim_whatever_else_is_present():
    """One contradicted link is unsupported even beside two strong links and a supplied one."""
    links = [_link(id="L1", tag=proof_pack.RECOMPUTED),
             _link(id="L2", tag=proof_pack.OBSERVED, source="a local run"),
             _link(id="L3", tag=proof_pack.CLIENT, source=None),
             _link(id="L4", tag=proof_pack.CONTRADICTED, source="L2",
                   shows="the value returned is a compiled constant")]
    verdict = proof_pack.judge(_claim(["L1", "L2", "L3", "L4"]), links)
    assert verdict["verdict"] == proof_pack.UNSUPPORTED, verdict
    assert "compiled constant" in verdict["reason"]


def test_a_derived_link_is_no_stronger_than_its_weakest_input():
    """`derived` is not a tag of its own: it resolves to the weakest thing behind it."""
    links = [_link(id="L1", tag=proof_pack.RECOMPUTED),
             _link(id="L2", tag=proof_pack.CLIENT, source=None),
             _link(id="L3", tag=proof_pack.DERIVED, source="L1 and L2",
                   inputs=["L1", "L2"], shows="computed from both")]
    assert proof_pack.resolve("L3", proof_pack._by_id(links)) == proof_pack.CLIENT

    links[1] = _link(id="L2", tag=proof_pack.OBSERVED, source="a local run")
    assert proof_pack.resolve("L3", proof_pack._by_id(links)) in proof_pack.STRONG


def test_a_derived_link_with_nothing_behind_it_is_refused():
    with pytest.raises(proof_pack.PackError):
        _link(id="L9", tag=proof_pack.DERIVED, inputs=[], shows="computed from nothing")


def test_a_claim_cannot_carry_its_own_verdict():
    with pytest.raises(proof_pack.PackError):
        _claim(["L1"], verdict="supported")


def test_a_claim_that_does_not_say_what_would_change_it_is_refused():
    with pytest.raises(proof_pack.PackError):
        proof_pack.claim(id="C-9", statement="a claim", chain=["L1"], would_change="")


def test_a_run_that_examined_nothing_cannot_carry_a_claim():
    """A tool run the run layer called `not-checked` produced no evidence."""
    links = [_link(id="L1", tag=proof_pack.RECOMPUTED,
                   run={"verdict": "not-checked", "reason": "no_count"})]
    verdict = proof_pack.judge(_claim(["L1"]), links)
    assert verdict["verdict"] == proof_pack.CANNOT_DETERMINE, verdict
    assert verdict["tag"] == proof_pack.MISSING


# --------------------------------------------------------------------------
# The renderer's refusal
# --------------------------------------------------------------------------

def _hand_built(verdict, chain):
    return {
        "format": "proof-pack/2",
        "case": {"id": "hand", "title": "hand built"},
        "findings": [{
            "id": "C-1",
            "statement": "the app returns a token",
            "verdict": verdict,
            "tag": proof_pack.RECOMPUTED,
            "reason": "because a caller said so",
            "chain": chain,
            "context": [],
            "would_change": "nothing",
            "steps": [],
            "notes": [],
        }],
        "links": [],
        "ai": {"used": False},
        "time": {"phases": []},
    }


def test_the_renderer_refuses_supported_while_a_critical_link_is_client_supplied():
    """The refusal is in the renderer, so a pack assembled by hand cannot be printed as supported."""
    pack = _hand_built(proof_pack.SUPPORTED, [
        {"id": "L1", "tag": proof_pack.RECOMPUTED, "shows": "exported"},
        {"id": "L2", "tag": proof_pack.CLIENT, "shows": "the customer's screenshot"},
    ])
    with pytest.raises(proof_pack.PackError) as caught:
        proof_pack.render(pack)
    assert "client_supplied_unverified" in str(caught.value)


def test_the_renderer_refuses_supported_when_a_critical_link_is_missing():
    pack = _hand_built(proof_pack.SUPPORTED, [
        {"id": "L1", "tag": proof_pack.MISSING, "shows": "no run was recorded"},
    ])
    with pytest.raises(proof_pack.PackError):
        proof_pack.render(pack)


def test_a_pack_whose_verdict_was_written_by_hand_is_refused():
    """`validate` recomputes the verdict from the tags and refuses a stronger word."""
    pack = _hand_built(proof_pack.SUPPORTED, [
        {"id": "L1", "tag": proof_pack.CLIENT, "shows": "the customer's log"},
    ])
    problems = proof_pack.validate(pack)
    assert any(problem.startswith("verdict_not_computed") for problem in problems), problems
    assert any(problem.startswith("supported_on_weak_link") for problem in problems), problems


# --------------------------------------------------------------------------
# What the pack is not allowed to say
# --------------------------------------------------------------------------

def test_the_pack_refuses_to_call_the_app_secure():
    for sentence in ("the app is secure", "a confirmed vulnerability was found",
                     "the report will be accepted", "the app is safe"):
        pack = _hand_built(proof_pack.SUPPORTED, [
            {"id": "L1", "tag": proof_pack.RECOMPUTED, "shows": "exported"},
        ])
        pack["findings"][0]["statement"] = sentence
        problems = proof_pack.validate(pack)
        assert any(problem.startswith("assurance") for problem in problems), (sentence, problems)


def test_a_sentence_that_denies_the_assurance_is_allowed():
    pack = _hand_built(proof_pack.SUPPORTED, [
        {"id": "L1", "tag": proof_pack.RECOMPUTED, "shows": "exported"},
    ])
    pack["findings"][0]["statement"] = "this does not say the app is secure"
    problems = proof_pack.validate(pack)
    assert not any(problem.startswith("assurance") for problem in problems), problems


# --------------------------------------------------------------------------
# The sample, end to end
# --------------------------------------------------------------------------

def _needs_sample():
    """The build and the run record are committed, so these tests always run.

    A missing fixture is a failure, not a skip: the sample is the deliverable, and
    a suite that quietly passes without it is a suite that would ship without it.
    """
    missing = [path for path in (os.path.join(CASE_DIR, "sample.apk"),
                                 os.path.join(CASE_DIR, "local-run", "observation.json"))
               if not os.path.isfile(path)]
    assert not missing, "the sample's build and run record are missing: %s" % missing


def _build(case_dir):
    import build_proof_pack_sample as builder
    return builder.build_pack(case_dir=case_dir)


def _copy_case(tmp_path):
    target = tmp_path / "case"
    shutil.copytree(CASE_DIR, target)
    return str(target)


def test_the_sample_lands_on_all_three_verdicts():
    _needs_sample()
    pack = _build(CASE_DIR)
    verdicts = {finding["id"]: finding["verdict"] for finding in pack["findings"]}
    assert verdicts == {"C-1": proof_pack.SUPPORTED,
                        "C-2": proof_pack.UNSUPPORTED,
                        "C-3": proof_pack.CANNOT_DETERMINE}, verdicts
    assert pack["counts"] == {proof_pack.SUPPORTED: 1, proof_pack.UNSUPPORTED: 1,
                              proof_pack.CANNOT_DETERMINE: 1}


def test_every_verdict_rests_on_the_tag_its_chain_weakest_link_carries():
    _needs_sample()
    pack = _build(CASE_DIR)
    for finding in pack["findings"]:
        assert finding["tag"] == proof_pack.weakest(
            item["tag"] for item in finding["chain"]), finding["id"]


def test_swapping_the_screenshot_falls_to_unsupported(tmp_path):
    """Tamper 1: a different image under the same name is not the file that was hashed."""
    _needs_sample()
    case = _copy_case(tmp_path)
    shot = os.path.join(case, "inputs", "evidence", "screenshot.png")
    before = _build(case)
    assert {f["id"]: f["verdict"] for f in before["findings"]}["C-3"] == \
        proof_pack.CANNOT_DETERMINE

    body = open(shot, "rb").read()
    with open(shot, "wb") as handle:
        handle.write(body[:64] + b"swapped" + body[71:])

    after = _build(case)
    verdicts = {f["id"]: f["verdict"] for f in after["findings"]}
    assert verdicts["C-3"] == proof_pack.UNSUPPORTED, verdicts
    link = [item for item in after["links"] if item["id"] == "L7"][0]
    assert link["tag"] == proof_pack.CONTRADICTED
    assert "not the one hashed at intake" in link["shows"]


def test_editing_a_timestamp_in_the_log_falls_to_unsupported(tmp_path):
    """Tamper 2: one edited byte in the customer's log is caught at intake."""
    _needs_sample()
    case = _copy_case(tmp_path)
    log = os.path.join(case, "inputs", "evidence", "logcat.txt")
    text = open(log, "r", encoding="utf-8").read()
    open(log, "w", encoding="utf-8").write(text.replace("18:31:07.882", "18:29:07.882"))

    after = _build(case)
    verdicts = {f["id"]: f["verdict"] for f in after["findings"]}
    assert verdicts["C-3"] == proof_pack.UNSUPPORTED, verdicts
    link = [item for item in after["links"] if item["id"] == "L5"][0]
    assert link["tag"] == proof_pack.CONTRADICTED


def test_deleting_the_build_hash_from_the_run_record_falls_to_cannot_determine(tmp_path):
    """Tamper 3: a run that does not name the build cannot carry a claim about it."""
    _needs_sample()
    case = _copy_case(tmp_path)
    path = os.path.join(case, "local-run", "observation.json")
    observation = json.loads(open(path, "r", encoding="utf-8").read())
    observation["apk"].pop("sha256", None)
    open(path, "w", encoding="utf-8").write(json.dumps(observation, indent=1))

    after = _build(case)
    verdicts = {f["id"]: f["verdict"] for f in after["findings"]}
    assert verdicts["C-1"] == proof_pack.CANNOT_DETERMINE, verdicts
    assert verdicts["C-2"] == proof_pack.UNSUPPORTED, verdicts
    link = [item for item in after["links"] if item["id"] == "L2"][0]
    assert link["tag"] == proof_pack.MISSING
    assert "cannot be bound" in link["shows"]


def test_the_committed_pack_is_what_the_pipeline_produces():
    _needs_sample()
    import build_proof_pack_sample as builder
    committed = os.path.join(CASE_DIR, "out", "proof-pack.json")
    assert os.path.isfile(committed), "the sample pack is not committed"
    stored = json.loads(open(committed, "r", encoding="utf-8").read())
    fresh = builder.build_pack()
    assert builder._normalised(stored) == builder._normalised(fresh)


def test_every_line_of_prose_in_the_pack_starts_with_a_capital():
    """A templated line whose subject went missing is caught here, not by a reader.

    Tables, headings, bullets, quotes and code are exempt; every other line is a
    sentence the pack prints, and a sentence that starts in lower case is a
    fragment a template left behind.
    """
    _needs_sample()
    rendered = proof_pack.render(_build(CASE_DIR))
    offenders = []
    for number, line in enumerate(rendered.split("\n"), start=1):
        text = line.strip()
        if not text or text[0] in "#|-`>0123456789" or text.startswith("**"):
            continue
        if text[0].islower():
            offenders.append((number, text[:100]))
    assert not offenders, offenders


def test_the_rendered_pack_says_nothing_about_the_app_being_safe():
    _needs_sample()
    pack = _build(CASE_DIR)
    rendered = proof_pack.render(pack)
    # The vocabulary block is where the pack says what it does not say, so the
    # scan starts where the pack starts saying things: the artefact and the
    # findings. A denial there is what the guard is for; a denial in the block
    # that declares the denials is the block doing its job.
    body = rendered.split("## The verdicts", 1)[1]
    lowered = body.lower()
    for word in proof_pack.ASSURANCE_WORDS:
        start = lowered.find(word)
        while start != -1:
            window = lowered[max(0, start - 24):start]
            assert any(negation in window for negation in proof_pack._NEGATIONS), \
                "%r appears without a denial near it" % word
            start = lowered.find(word, start + 1)
