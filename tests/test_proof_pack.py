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
import re
import shutil
import subprocess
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


def test_a_run_that_found_nothing_in_its_scope_cannot_carry_a_claim():
    """The other side of the same tree: a run that examined its scope and found
    nothing there is the opposite of the finding a claim needs."""
    links = [_link(id="L1", tag=proof_pack.RECOMPUTED,
                   run={"verdict": "no_finding_in_checked_scope",
                        "reason": "no_finding_in_checked_scope",
                        "limits": {"surface": "api.example.test",
                                   "check_class": "network traffic",
                                   "at": "2026-12-22T10:00:00Z"}})]
    verdict = proof_pack.judge(_claim(["L1"]), links)
    assert verdict["verdict"] == proof_pack.CANNOT_DETERMINE, verdict
    assert verdict["tag"] == proof_pack.MISSING
    assert "api.example.test" in verdict["reason"]


def test_a_found_run_does_not_become_a_supported_claim_without_a_link_that_carries_it():
    """A tool verdict says what happened in a run; a pack verdict says whether the
    evidence supports a claim. They are different trees, and the only bridge is a
    link tagged `recomputed_from_supplied_apk` or `observed_in_local_run`: the tag
    that asserts the run's finding is this item. A chain that reaches `supported`
    while the run's `found` rides on any other tag has converted one into the other
    without walking the chain, so it is refused and the missing link is named."""
    links = [_link(id="L1", tag=proof_pack.QUOTED, source="policy.md",
                   shows="the policy permits static analysis of a supplied build",
                   run={"verdict": "found", "reason": "found_with_pair"})]
    verdict = proof_pack.judge(_claim(["L1"]), links)
    assert verdict["verdict"] == proof_pack.CANNOT_DETERMINE, verdict
    assert "L1" in verdict["reason"], verdict["reason"]
    assert proof_pack.RECOMPUTED in verdict["reason"], verdict["reason"]
    # The same link without a run verdict on it is an ordinary quote, and a chain
    # of quotes is still allowed to carry a claim about the policy itself.
    plain = [_link(id="L1", tag=proof_pack.QUOTED, source="policy.md",
                   shows="the policy permits static analysis of a supplied build")]
    assert proof_pack.judge(_claim(["L1"]), plain)["verdict"] == proof_pack.SUPPORTED


def test_a_derived_link_from_an_observed_one_still_counts_as_walked():
    """The guard is about the path, not about the tag's spelling: a derived link
    that resolves to `observed_in_local_run` did carry the run into the chain."""
    links = [_link(id="L1", tag=proof_pack.OBSERVED, source="a local run"),
             _link(id="L2", tag=proof_pack.DERIVED, source="L1", inputs=["L1"],
                   shows="computed from the run",
                   run={"verdict": "found", "reason": "found_with_pair"})]
    verdict = proof_pack.judge(_claim(["L1", "L2"]), links)
    assert verdict["verdict"] == proof_pack.SUPPORTED, verdict


def test_the_mapping_from_a_weakest_link_to_a_verdict_is_one_table():
    """`contradicted` is the only route to unsupported.

    The gap this closes: evidence that was checked and is inconclusive proves
    neither the claim nor its opposite, and the old definition had nowhere for it
    to go, so it landed in `unsupported` - a stronger statement than the evidence
    supports. The table is now explicit, and every tag is walked here.
    """
    assert proof_pack.verdict_for_tag(proof_pack.CONTRADICTED) == proof_pack.UNSUPPORTED
    for tag in (proof_pack.MISSING, proof_pack.CLIENT):
        assert proof_pack.verdict_for_tag(tag) == proof_pack.CANNOT_DETERMINE
    for tag in (proof_pack.RECOMPUTED, proof_pack.OBSERVED, proof_pack.QUOTED):
        assert proof_pack.verdict_for_tag(tag) == proof_pack.SUPPORTED
    # A tag this build does not know is never a promotion.
    assert proof_pack.verdict_for_tag("something_new") == proof_pack.CANNOT_DETERMINE


def test_evidence_that_was_checked_and_is_inconclusive_is_not_unsupported():
    """A run that examined the question and could not settle it is not a
    contradiction, and must not be reported as one."""
    links = [_link(id="L1", tag=proof_pack.OBSERVED, source="a local run",
                   shows="the activity answered, but the response carried no account",
                   run={"verdict": "not-checked", "reason": "run_partial"})]
    verdict = proof_pack.judge(_claim(["L1"]), links)
    assert verdict["verdict"] == proof_pack.CANNOT_DETERMINE, verdict
    assert verdict["tag"] == proof_pack.MISSING
    assert "cannot be determined" in verdict["reason"]
    assert proof_pack.CANNOT_DETERMINE in proof_pack.MEANING
    assert "inconclusive" in proof_pack.MEANING[proof_pack.CANNOT_DETERMINE]


def _inconclusive_pack():
    links = [_link(id="L1", tag=proof_pack.OBSERVED, source="a local run",
                   shows="the activity answered, but the result carried no account",
                   run={"verdict": "not-checked", "reason": "run_partial"})]
    return proof_pack.pack(
        case={"id": "inconclusive", "title": "inconclusive evidence"},
        artefact={"name": "app.apk", "sha256": "0" * 64, "bytes": 1,
                  "package": "com.example.app"},
        policy={}, claims=[_claim(["L1"])], links=links,
        runs=[{"tool": "mobile_intent_survey", "verdict": "not-checked",
               "reason": "run_partial", "requests_sent": 0, "files_examined": 1}],
        coverage=proof_pack.vrt_coverage(ROOT), ai={"used": False},
        time={"phases": [], "total_seconds": 0.0},
        generated_at="2026-12-22T11:00:00Z")


def test_a_link_that_was_checked_and_could_not_settle_it_says_so_where_a_reader_meets_it():
    """The tag is `missing`; the pack must not let that read as "nobody looked".

    The chain's tag is the vocabulary's, and it stays `missing` because the seven
    tags are frozen. What the pack controls is the sentence beside it: an
    inconclusive link says, in the table cell a reader reads, that the run
    examined the question and could not settle it.
    """
    rendered = proof_pack.render(_inconclusive_pack())
    finding = rendered.split("## Finding 1", 1)[1].split("## Gaps", 1)[0]
    assert "inconclusive rather than absent" in finding
    assert "could not settle it" in finding
    assert "examined nothing" not in finding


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


def test_the_renderer_refuses_supported_when_a_run_verdict_was_not_carried():
    """The refusal names the link that is missing, so a caller can fix the chain."""
    pack = _hand_built(proof_pack.SUPPORTED, [
        {"id": "L1", "tag": proof_pack.QUOTED, "shows": "the policy permits it",
         "run_verdict": "found"},
    ])
    with pytest.raises(proof_pack.PackError) as caught:
        proof_pack.render(pack)
    assert "L1" in str(caught.value)
    assert proof_pack.RECOMPUTED in str(caught.value)
    assert any(problem.startswith("run_verdict_without_a_link")
               for problem in proof_pack.validate(pack))


def test_a_pack_without_a_coverage_section_is_refused():
    """The limit of the mapping is part of the pack, not a note beside it."""
    pack = _hand_built(proof_pack.SUPPORTED, [
        {"id": "L1", "tag": proof_pack.RECOMPUTED, "shows": "exported"},
    ])
    assert "coverage" in proof_pack.validate(pack)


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


def test_every_claim_in_the_sample_sits_on_the_side_its_weakest_link_gives_it():
    """The sample walked through the mapping, claim by claim.

    A future edit that quietly promotes a weak claim fails here: each finding's
    verdict has to equal what its own weakest link gives it, and the three claims
    are named so a change in the sample's shape is visible too.
    """
    _needs_sample()
    pack = _build(CASE_DIR)
    for finding in pack["findings"]:
        weakest = proof_pack.weakest(item["tag"] for item in finding["chain"])
        assert finding["verdict"] == proof_pack.verdict_for_tag(weakest), (
            finding["id"], weakest, finding["verdict"])
    by_id = {finding["id"]: finding for finding in pack["findings"]}
    assert by_id["C-1"]["tag"] == proof_pack.OBSERVED
    assert by_id["C-1"]["verdict"] == proof_pack.SUPPORTED
    assert by_id["C-2"]["tag"] == proof_pack.CONTRADICTED
    assert by_id["C-2"]["verdict"] == proof_pack.UNSUPPORTED
    assert by_id["C-3"]["tag"] == proof_pack.MISSING
    assert by_id["C-3"]["verdict"] == proof_pack.CANNOT_DETERMINE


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


def test_the_workflow_does_not_write_to_the_branch():
    """A record committed by the job that made it is not reviewable evidence.

    The run uploads what it produced and says whether the committed record still
    matches; it never pushes. A write token in this job would also let a
    compromised step land a record nobody read.
    """
    body = open(os.path.join(ROOT, ".github", "workflows",
                             "proof-pack-sample.yml"), encoding="utf-8").read()
    # The workflow's own default is read. The single write is on the job that runs
    # the device, and it may only propose the files it generated in a pull request:
    # no direct push to the branch under test, no merge, no force. Read as text so
    # the suite does not need a YAML dependency for two assertions.
    head, _, job = body.partition("jobs:")
    assert "permissions:\n  contents: read" in head
    assert "    permissions:\n      contents: write\n      pull-requests: write" in job
    assert "proof-pack-sample-run" in body
    assert "git push origin main" not in body
    assert "gh pr merge" not in body
    assert "--force" not in body
    # And the key is not here either: the job builds unsigned, and a signed build
    # arriving from outside is checked before a device sees it.
    assert "verify_signed_sample.py check" in body
    assert "--unsigned" in body


def test_the_build_is_signed_by_the_one_pinned_test_key():
    """A build signed by another key is not the build the pack is about.

    The fingerprint is pinned in `cases/proof-pack-sample/signer.json`, and the
    build script refuses a keystore whose fingerprint is not the pin. This test
    checks the same property on the committed build, so a rebuild with a
    different key fails here even if nobody reads the build log.
    """
    import subprocess
    _needs_sample()
    signer = json.loads(open(os.path.join(CASE_DIR, "signer.json"), encoding="utf-8").read())
    script = os.path.join(ROOT, "data", "scripts", "apk_provenance.py")
    out = subprocess.run([sys.executable, script, "--apk",
                          os.path.join(CASE_DIR, "sample.apk"), "--json"],
                         capture_output=True, text=True, timeout=120).stdout
    provenance = json.loads(out)["results"]["provenance"]
    observed = {item["sha256"].replace(":", "").lower()
                for item in provenance.get("signers") or []}
    pinned = signer["sha256"].replace(":", "").lower()
    assert observed == {pinned}, (observed, pinned)


def test_a_pack_build_never_modifies_the_build_it_reads():
    """The original signer is part of the evidence, so nothing may rewrite the file."""
    _needs_sample()
    apk = os.path.join(CASE_DIR, "sample.apk")
    before = proof_pack.digest(apk)
    _build(CASE_DIR)
    assert proof_pack.digest(apk) == before


def _load_builder():
    """The pack builder as a module, so a test can build and check in one process."""
    import importlib.util
    path = os.path.join(ROOT, "scripts", "build_proof_pack_sample.py")
    spec = importlib.util.spec_from_file_location("build_proof_pack_sample", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_one_line_edit_to_the_committed_markdown_fails_the_check(tmp_path):
    """The markdown is the artefact a customer reads, so it is checked too.

    Comparing only the JSON let the rendered document drift while CI stayed green:
    a false assurance in the product's own repository, of exactly the kind the
    product exists to argue against.
    """
    builder = _load_builder()
    written = builder.write(builder.build_pack(), case_dir=str(tmp_path))
    edited = open(written["markdown"], encoding="utf-8").read().replace(
        "## Time this pack took", "## Time this pack took, edited by hand", 1)
    with open(written["markdown"], "w", encoding="utf-8") as handle:
        handle.write(edited)

    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "build_proof_pack_sample.py"),
         "--check", "--against", os.path.join(str(tmp_path), "out")],
        capture_output=True, text=True, timeout=300, cwd=ROOT)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "proof-pack.md" in result.stdout
    assert "line" in result.stdout


def test_the_pack_written_today_is_what_the_check_accepts(tmp_path):
    """The same check on an untouched copy passes, so the test above proves the edit."""
    builder = _load_builder()
    builder.write(builder.build_pack(), case_dir=str(tmp_path))
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "build_proof_pack_sample.py"),
         "--check", "--against", os.path.join(str(tmp_path), "out")],
        capture_output=True, text=True, timeout=300, cwd=ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "markdown" in result.stdout


def test_a_pack_rebuilt_from_the_committed_record_is_the_committed_pack():
    """The check's question: does the generator still produce the committed pack?

    Not "did another run produce a different one". The record carries the run's own
    timestamps, so rebuilding from a new record would differ every time and the
    comparison would be red whenever the pipeline worked.
    """
    builder = _load_builder()
    fresh = builder.build_pack()
    out = os.path.join(ROOT, "cases", "proof-pack-sample", "out")
    committed = json.load(open(os.path.join(out, "proof-pack.json"), encoding="utf-8"))
    assert builder._normalised(fresh) == builder._normalised(committed)
    assert (builder._normalised_markdown(builder._render_for_check(fresh))
            == builder._normalised_markdown(
                open(os.path.join(out, "proof-pack.md"), encoding="utf-8").read()))


def test_a_record_edited_without_regenerating_fails_the_check(tmp_path):
    """A record edited without regenerating the pack is the drift this catches."""
    builder = _load_builder()
    case = tmp_path / "case"
    shutil.copytree(os.path.join(ROOT, "cases", "proof-pack-sample"), case)
    record = case / "local-run" / "observation.json"
    document = json.loads(record.read_text(encoding="utf-8"))
    # produced_at reaches the pack's run section, so an edit to it is a content
    # difference the check has to see. The measured seconds would not be: the check
    # normalises the timings, because a rebuild cannot reproduce them.
    document["produced_at"] = "2026-12-22T00:00:01Z"
    record.write_text(json.dumps(document, indent=1), encoding="utf-8")

    fresh = builder.build_pack(case_dir=str(case))
    committed = json.load(open(case / "out" / "proof-pack.json", encoding="utf-8"))
    assert builder._normalised(fresh) != builder._normalised(committed), (
        "an edited record produced the same pack, so the check cannot see it")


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


def test_the_coverage_section_counts_the_library_and_names_the_two_it_refuses():
    """The denominator, the two refusals, the version and the date are computed.

    The numbers come from the class library, the class map and the vendored
    taxonomy, so a class added without a row, or a row whose id has drifted out of
    the taxonomy, changes this section instead of passing silently.
    """
    from engine import class_library

    coverage = proof_pack.vrt_coverage(ROOT)
    assert coverage["library_classes"] == len(class_library.CLASSES)
    assert coverage["mapped"] + len(coverage["unmapped"]) == coverage["library_classes"]
    assert sorted(row["class"] for row in coverage["unmapped"]) == [
        "android_dangerous_permission", "android_insecure_build"]
    assert all(row["refusal_code"] == proof_pack.VRT_UNMAPPED
               for row in coverage["unmapped"])
    assert coverage["taxonomy"]["version"] == "1.19.1"
    assert coverage["taxonomy"]["sha256"]
    assert coverage["read_at"]


def test_the_pack_shows_the_limit_of_the_mapping_inside_the_document():
    """A reader meets the denominator and the two refusals without leaving the pack."""
    _needs_sample()
    rendered = proof_pack.render(_build(CASE_DIR))
    coverage_at = rendered.find("## Coverage")
    artefact_at = rendered.find("## The artefact")
    assert coverage_at != -1 and artefact_at != -1
    assert coverage_at < artefact_at
    section = rendered[coverage_at:artefact_at]
    assert "library classes | 12" in section
    assert "android_insecure_build" in section
    assert "android_dangerous_permission" in section
    assert proof_pack.VRT_UNMAPPED in section
    assert "1.19.1" in section


def test_a_run_that_reported_no_finding_prints_its_scope_in_the_runs_table():
    """The middle verdict is never printed without the scope it is about."""
    _needs_sample()
    pack = _build(CASE_DIR)
    pack["runs"] = [{
        "tool": "crtsh",
        "version": "1.0.0",
        "verdict": "no_finding_in_checked_scope",
        "reason": "no_finding_in_checked_scope",
        "limits": {"surface": "api.northwind.example",
                   "check_class": "network traffic",
                   "at": "2026-12-22T10:00:00Z"},
        "requests_sent": 3,
        "files_examined": 0,
    }]
    rendered = proof_pack.render(pack)
    assert ("no_finding_in_checked_scope` (surface api.northwind.example; "
            "network traffic; at 2026-12-22T10:00:00Z)") in rendered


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
        # Whole words: the coverage section names taxonomy entries such as
        # `insecure_data_transport...`, and "insecure" is not this pack saying
        # something is secure.
        for match in re.finditer(r"\b%s\b" % re.escape(word), lowered):
            window = lowered[max(0, match.start() - 24):match.start()]
            assert any(negation in window for negation in proof_pack._NEGATIONS), \
                "%r appears without a denial near it" % word


# --------------------------------------------------------------------------
# The same observation twice
#
# The proposal step asks this before it commits a record and a megabyte of
# screens: an unchanged build and harness produce the same outcomes, captures and
# logs, and only the clock and the run URL differ. A record that differs only in
# those is the record already committed, and the screens must not be re-committed
# because a status-bar clock changed the PNG.

def _record(**overrides):
    record = {
        "format": "local-run/1",
        "case": "pp-northwind-tickets-4-2-1",
        "produced_at": "2026-12-23T13:16:21Z",
        "source": {"workflow": ".github/workflows/proof-pack-sample.yml",
                   "script": "scripts/proof_pack_sample_run.sh",
                   "run": "https://github.com/Noursms1/curated-arsenal/actions/runs/1",
                   "commit": "a" * 40},
        "device": {"api": "30", "serial": "EMULATOR1"},
        "apk": {"sha256": "b" * 64, "package": "com.northwind.tickets"},
        "probe": {"outcome": "started_with_result",
                  "response": {"data_back": {"extras": {"token": "NW-DEMO-TOKEN-0001"}}},
                  "screenshots": [{"at": "01-after-send", "captured": True,
                                   "path": "evidence/screens/declared-00-01-after-send.png",
                                   "bytes": 540386}],
                  "logcat_target": ["12-22 13:16:12.502  9001  9001 I App: started"]},
        "probe_seconds": 11.64,
        "exit_code": 0,
        "refusal": None,
    }
    record.update(overrides)
    return record


def test_the_same_observations_with_a_new_clock_and_run_url_are_the_same():
    first = _record()
    second = _record(produced_at="2026-12-23T18:00:00Z", probe_seconds=12.9)
    second["source"] = dict(second["source"], run="https://github.com/x/y/actions/runs/2")
    assert proof_pack.same_observations(first, second), \
        "a different clock and run URL are not a different observation"


def test_one_changed_observation_is_a_different_record():
    first = _record()
    second = _record()
    second["probe"]["outcome"] = "refused"
    assert not proof_pack.same_observations(first, second)


def test_a_capture_whose_image_bytes_differ_is_the_same_observation():
    """The emulator's clock changes the PNG and its size; it does not change what ran.

    Keeping the size in the comparison would let a status-bar clock defeat the skip
    and put a megabyte of screens in the history for a sample that did not change.
    """
    first = _record()
    second = _record()
    second["probe"]["screenshots"] = [{"at": "01-after-send", "captured": True,
                                       "path": "evidence/screens/declared-00-01-after-send.png",
                                       "bytes": 539049}]
    assert proof_pack.same_observations(first, second)


def test_a_capture_that_moved_to_another_point_is_a_different_record():
    first = _record()
    second = _record()
    second["probe"]["screenshots"] = [{"at": "02-after-2s", "captured": True,
                                       "path": "evidence/screens/declared-00-02-after-2s.png",
                                       "bytes": 540386}]
    assert not proof_pack.same_observations(first, second)


def test_a_capture_that_did_not_happen_is_a_different_record():
    first = _record()
    second = _record()
    second["probe"]["screenshots"] = [{"at": "01-after-send", "captured": False,
                                       "reason": "screencap wrote no bytes"}]
    assert not proof_pack.same_observations(first, second)


def test_the_comparison_does_not_change_the_records_it_compares():
    first = _record()
    second = _record()
    proof_pack.same_observations(first, second)
    assert first["produced_at"] == "2026-12-23T13:16:21Z"
    assert "run" in first["source"]


def test_a_record_that_is_not_an_object_is_refused_rather_than_compared():
    with pytest.raises(ValueError):
        proof_pack.observation_of(["not", "a", "record"])


def test_the_cli_answers_the_proposal_step(tmp_path):
    """0 for the same observation, 1 for a different one, 2 for a record it cannot read."""
    script = os.path.join(ROOT, "scripts", "proof_pack_record_same.py")
    committed = tmp_path / "committed.json"
    fresh = tmp_path / "fresh.json"
    committed.write_text(json.dumps(_record()), encoding="utf-8")
    fresh.write_text(json.dumps(_record(produced_at="2026-12-23T19:00:00Z")), encoding="utf-8")

    same = subprocess.run([sys.executable, script, "--committed", str(committed),
                           "--fresh", str(fresh)], capture_output=True, text=True)
    assert same.returncode == 0, same.stdout + same.stderr

    fresh.write_text(json.dumps(_record(probe={"outcome": "crash"})), encoding="utf-8")
    different = subprocess.run([sys.executable, script, "--committed", str(committed),
                                "--fresh", str(fresh)], capture_output=True, text=True)
    assert different.returncode == 1

    broken = subprocess.run([sys.executable, script, "--committed", str(committed),
                             "--fresh", str(tmp_path / "missing.json")],
                            capture_output=True, text=True)
    assert broken.returncode == 2, "an unreadable record is not an answer"


def test_the_pack_says_where_the_screens_are_when_the_record_points_at_them():
    """A pack that stays silent would read as a run that captured nothing."""
    a_pack = proof_pack.pack(
        case={"id": "c", "title": "t"},
        artefact={"name": "sample.apk", "sha256": "a" * 64, "bytes": 1, "package": "p",
                  "screens_note": ("The screens are in the run artifact `proof-pack-sample-run`, "
                                   "and GitHub deletes it one day.")},
        policy={}, claims=[], links=[],
        runs=[{"tool": "mobile_intent_survey", "verdict": "found", "requests_sent": 0,
               "files_examined": 1}],
        coverage=proof_pack.vrt_coverage(ROOT), ai={"used": False},
        time={"phases": [], "total_seconds": 0.0},
        generated_at="2026-12-23T12:00:00Z",
    )
    page = proof_pack.render(a_pack)
    assert "proof-pack-sample-run" in page
    assert "GitHub deletes it one day" in page


def test_the_screens_are_no_longer_a_path_the_run_may_write():
    """They stay in the run's artifact, so a run that writes them into the tree is refused."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import proof_pack_generated_changes as generated
    assert not generated.is_generated(
        "cases/proof-pack-sample/local-run/evidence/screens/declared-00-01-after-send.png")
    assert generated.is_generated("cases/proof-pack-sample/local-run/observation.json")
