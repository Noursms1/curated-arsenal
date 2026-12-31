# -*- coding: utf-8 -*-
"""Provenance, checked against a container this repository signed itself.

The sample is built in `tests/apk_signing_fixtures.py`: two key pairs written
there, a certificate built from one of them field by field, JAR manifest digests
computed from the entries the builder wrote, and a v2 block assembled and signed
over a file whose sections the builder laid out. So the right answer for every
assertion below is the builder's own input rather than a claim about a download.

What is asserted, and why each one is not decoration:

  * the signer's fingerprint is the certificate the builder signed with, and the
    expected identity is what decides the verdict - a check that reports "signed"
    without saying by whom answers nothing about a repack;
  * the same container with one byte flipped inside an entry is not proven, and
    the finding says which digest failed - the differential a check that only
    reports success cannot pass;
  * a container signed by the mirror key is refused by identity even though its
    signature is perfectly valid, which is the Uptodown case;
  * a v1 signer and a v2 signer that disagree are reported as a disagreement;
  * an entry added after signing is named, because that is how a mirror injects
    a file into someone else's build.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))
sys.path.insert(0, os.path.join(BASE_DIR, "data", "scripts"))

import apk_signing_fixtures as signing  # noqa: E402
import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402

SCRIPT = os.path.join(BASE_DIR, "data", "scripts", "apk_provenance.py")


def sandbox() -> Path:
    path = Path(runner.work_dir())
    path.mkdir(parents=True, exist_ok=True)
    return path


def signed(name="signed.apk", **kwargs):
    path, facts = signing.build_signed_apk(directory=str(sandbox()), **kwargs)
    if name != "fixture-signed.apk":
        renamed = sandbox() / name
        os.replace(path, renamed)
        facts["path"] = str(renamed)
        path = str(renamed)
    return path, facts


def run(*args):
    return runner.run_tool(SCRIPT, [str(a) for a in args], timeout=180)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "completed", body
    return body


def provenance(result):
    return document(result)["results"]["provenance"]


def refusals(result):
    assert result["exit_code"] == 2, result["stdout"] + result["stderr"]
    return json.loads(result["stdout"])


# ---------------------------------------------------------------------------
# Ground truth: the signer is the key the builder used
# ---------------------------------------------------------------------------
def test_a_signed_container_is_proven_and_the_signer_is_the_key_that_signed_it():
    path, facts = signed()
    expected = facts["signers"]["v2"]
    body = document(run("--apk", path, "--json", "--no-full-document",
                        "--expected-cn", expected["cn"],
                        "--expected-signer-sha256", expected["sha256"]))
    prov = body["results"]["provenance"]

    assert prov["verdict"] == "proven", prov["reasons"]
    assert prov["checks"]["signature_verified"] is True
    assert prov["checks"]["signer_matches_expected"] is True
    assert prov["schemes"]["v1"]["signed"] is True
    assert prov["schemes"]["v2"]["signed"] is True
    assert [signer["sha256"].replace(":", "") for signer in prov["signers"]] == [expected["sha256"]]
    assert prov["signers"][0]["subject"]["CN"] == expected["cn"]
    assert sorted(prov["signers"][0]["schemes"]) == ["v1", "v2"]
    assert body["findings"] == []


def test_the_fingerprint_is_derived_from_the_certificate_rather_than_pasted():
    certificate = signing.certificate(signing.VENDOR)
    expected = hashlib.sha256(certificate).hexdigest()
    assert signing.fingerprint(certificate) == expected
    path, _facts = signed("fingerprint.apk")
    prov = provenance(run("--apk", path, "--json", "--no-full-document"))
    assert prov["signers"][0]["sha256"].replace(":", "") == expected


# ---------------------------------------------------------------------------
# The differential: one flipped byte inside an entry
# ---------------------------------------------------------------------------
def test_one_flipped_byte_inside_an_entry_is_not_proven_and_the_digest_is_named():
    path, facts = signed("tampered.apk", tamper=True)
    body = document(run("--apk", path, "--json", "--no-full-document"))
    prov = body["results"]["provenance"]

    assert prov["verdict"] == "not_proven"
    assert "digests_match" in prov["reasons"]
    assert prov["checks"]["digests_match"] is False
    kinds = [finding["kind"] for finding in body["findings"]]
    assert "apk_signature_digest_mismatch" in kinds
    mismatch = next(finding for finding in body["findings"]
                    if finding["kind"] == "apk_signature_digest_mismatch")
    assert mismatch["severity"] == "critical"


def test_the_untampered_build_of_the_same_container_still_verifies():
    # The pair that makes the previous test mean something: the same builder,
    # without the flipped byte, must report a verified signature.
    path, _facts = signed("clean.apk")
    prov = provenance(run("--apk", path, "--json", "--no-full-document"))
    assert prov["verdict"] == "proven"
    assert prov["checks"]["digests_match"] is True


# ---------------------------------------------------------------------------
# Identity: a valid signature by the wrong key is a repack
# ---------------------------------------------------------------------------
def test_a_container_signed_by_a_mirror_is_refused_by_identity():
    path, facts = signed("repack.apk", v1_key="mirror", v2_key="mirror")
    vendor = facts["truth"]["package"]
    body = document(run("--apk", path, "--json", "--no-full-document",
                        "--package", vendor,
                        "--expected-cn", signing.VENDOR["cn"],
                        "--expected-signer-sha256", signing.fingerprint(signing.certificate(signing.VENDOR))))
    prov = body["results"]["provenance"]

    assert prov["verdict"] == "not_proven"
    assert prov["checks"]["signature_verified"] is True, "the mirror's signature is valid; that is the point"
    assert prov["checks"]["signer_matches_expected"] is False
    assert prov["signers"][0]["subject"]["CN"] == signing.MIRROR["cn"]
    assert "apk_signer_mismatch" in [finding["kind"] for finding in body["findings"]]


def test_two_schemes_signed_by_different_keys_are_a_disagreement():
    path, _facts = signed("disagree.apk", v1_key="vendor", v2_key="mirror")
    body = document(run("--apk", path, "--json", "--no-full-document"))
    prov = body["results"]["provenance"]

    assert prov["checks"]["signers_agree"] is False
    assert prov["verdict"] == "not_proven"
    assert "apk_signer_disagreement" in [finding["kind"] for finding in body["findings"]]
    assert len(prov["signers"]) == 2


# ---------------------------------------------------------------------------
# What the schemes are, one at a time
# ---------------------------------------------------------------------------
def test_a_v1_only_container_is_proven_by_its_jar_signature():
    path, _facts = signed("v1only.apk", sign_v2=False)
    prov = provenance(run("--apk", path, "--json", "--no-full-document"))
    assert prov["schemes"]["v1"]["signed"] is True
    assert prov["schemes"]["v2"]["present"] is False
    assert prov["verdict"] == "proven"


def test_a_v2_only_container_is_proven_by_its_signing_block():
    path, _facts = signed("v2only.apk", sign_v1=False)
    prov = provenance(run("--apk", path, "--json", "--no-full-document"))
    assert prov["schemes"]["v1"]["present"] is False
    assert prov["schemes"]["v2"]["signed"] is True
    assert prov["verdict"] == "proven"


def test_an_unsigned_container_is_not_proven():
    blob, truth = re_fixtures.build_apk()
    path = sandbox() / "unsigned.apk"
    path.write_bytes(blob)
    body = document(run("--apk", path, "--json", "--no-full-document"))
    prov = body["results"]["provenance"]
    assert prov["verdict"] == "not_proven"
    assert prov["checks"]["signature_verified"] is False
    assert prov["signers"] == []
    assert "apk_signature_absent_or_unverified" in [finding["kind"] for finding in body["findings"]]


# ---------------------------------------------------------------------------
# The comparisons the caller asks for
# ---------------------------------------------------------------------------
def test_a_published_hash_that_does_not_match_is_reported():
    path, facts = signed("hash.apk")
    body = document(run("--apk", path, "--json", "--no-full-document",
                        "--source-url", "https://mirror.example/app.apk",
                        "--source-published", "md5:" + "0" * 32,
                        "--source-published", "sha256:" + facts["sha256"]))
    prov = body["results"]["provenance"]
    assert prov["checks"]["hash_matches_published"] is False
    assert prov["verdict"] == "not_proven"
    comparison = {item["algorithm"]: item["matches"] for item in prov["source"]["comparisons"]}
    assert comparison == {"md5": False, "sha256": True}
    assert "apk_hash_mismatch" in [finding["kind"] for finding in body["findings"]]


def test_the_package_name_is_compared_when_the_run_names_one():
    path, facts = signed("package.apk")
    prov = provenance(run("--apk", path, "--json", "--no-full-document",
                          "--package", "com.example.not.the.one"))
    assert prov["checks"]["package_matches_expected"] is False
    assert prov["verdict"] == "not_proven"


def test_an_entry_added_after_signing_is_named():
    path, facts = signed("injected.apk", sign_v2=False, uncovered_entry=("assets/mirror/installer.apk", b"PK\x03\x04payload"))
    body = document(run("--apk", path, "--json", "--no-full-document"))
    prov = body["results"]["provenance"]
    assert prov["schemes"]["v1"]["unsigned_count"] == 1
    assert prov["schemes"]["v1"]["unsigned_entries"] == ["assets/mirror/installer.apk"]
    assert prov["checks"]["all_entries_signed"] is False
    assert "apk_unsigned_entries" in [finding["kind"] for finding in body["findings"]]


# ---------------------------------------------------------------------------
# Refusals: the answer cannot be given, and the class says why
# ---------------------------------------------------------------------------
def test_a_remote_target_is_refused_by_class():
    body = refusals(run("--apk", "https://mirror.example/app.apk", "--json"))
    assert body["refusal"] == "not_a_local_file"


def test_a_file_that_is_not_there_is_refused_by_class():
    body = refusals(run("--apk", str(sandbox() / "absent.apk"), "--json"))
    assert body["refusal"] == "not_a_local_file"


def test_a_file_that_is_not_an_apk_is_refused_by_class():
    path = sandbox() / "notes.txt"
    path.write_text("this is not a container", encoding="utf-8")
    body = refusals(run("--apk", path, "--json"))
    assert body["refusal"] == "not_an_apk"


def test_a_file_over_the_cap_is_refused_by_class():
    import io
    import contextlib
    import apk_provenance

    path, _facts = signed("big.apk")
    # The cap is a module constant, so the refusal is driven here rather than by
    # writing a 512 MB file: the class a large package meets is the same one.
    original = apk_provenance.APK_LIMIT
    apk_provenance.APK_LIMIT = 8
    buffer = io.StringIO()
    try:
        with contextlib.redirect_stdout(buffer):
            code = apk_provenance.main(["--apk", path, "--json"])
    finally:
        apk_provenance.APK_LIMIT = original
    assert code == 2
    assert json.loads(buffer.getvalue())["refusal"] == "too_large"


# ---------------------------------------------------------------------------
# What a reader receives
# ---------------------------------------------------------------------------
def test_the_full_document_is_written_and_its_hash_is_the_file():
    path, facts = signed("document.apk")
    prov = provenance(run("--apk", path, "--json"))
    block = prov["report"]["full_document"]
    assert block, prov["report"]
    document_path = Path(block["path"])
    assert document_path.is_file()
    assert hashlib.sha256(document_path.read_bytes()).hexdigest() == block["sha256"]
    body = json.loads(document_path.read_text(encoding="utf-8"))
    assert len(body["entries"]) == len(facts["entries"])
    assert body["provenance"]["verdict"] == "proven"


def test_a_run_without_the_full_document_says_so():
    path, _facts = signed("nodocument.apk")
    prov = provenance(run("--apk", path, "--json", "--no-full-document"))
    assert prov["report"]["full_document"] is None
    assert "--no-full-document" in prov["report"]["note"]


# ---------------------------------------------------------------------------
# The program's policy decides the stage
# ---------------------------------------------------------------------------
def test_a_stage_the_policy_does_not_address_is_refused_by_class():
    path, _facts = signed("policy.apk")
    body = refusals(run("--apk", path, "--program", "coinbase", "--stage", "produce", "--json"))
    assert body["refusal"] == "stage_silent_in_policy"
    assert "not addressed" in body["detail"]


def test_a_program_with_no_policy_record_refuses_every_governed_stage():
    path, _facts = signed("policy-unknown.apk")
    body = refusals(run("--apk", path, "--program", "no-such-program", "--stage", "analyse", "--json"))
    assert body["refusal"] == "stage_silent_in_policy"
    assert "no policy record" in body["detail"]


def test_a_permitted_stage_runs_and_the_record_carries_the_policy_it_rested_on():
    path, _facts = signed("policy-ok.apk")
    prov = provenance(run("--apk", path, "--program", "coinbase", "--stage", "analyse",
                          "--json", "--no-full-document"))
    assert prov["verdict"] == "proven"
    assert prov["policy"]["state"] == "offline"
    assert prov["policy"]["source"] == "https://hackerone.com/coinbase"
    assert prov["record"]["stage"] == "analyse"
    assert prov["record"]["policy_state"] == "offline"


def test_a_bounded_stage_runs_and_its_constraints_ride_in_the_result():
    """PayPal's produce stage is neither granted outright nor refused.

    The policy sets a ceiling on what a proof may do while presupposing that a proof
    exists, so the run must go ahead and carry the ceiling out with it: a stage that
    stopped here would refuse a stage the program contemplates, and one that dropped
    the constraints would leave the bound in a file the operator never reads.
    """
    path, _facts = signed("policy-bounded.apk")
    prov = provenance(run("--apk", path, "--program", "paypal", "--stage", "produce",
                          "--json", "--no-full-document"))
    assert prov["verdict"] == "proven"
    policy = prov["policy"]
    assert policy["state"] == "bounded"
    assert policy["basis_strength"] == "implied"
    assert policy["accepting_submissions"] is True
    constraints = policy["constraints"]
    assert "minimum proof" in constraints["purpose"]
    by_kind = {}
    for item in constraints["policy_quotes"]:
        by_kind.setdefault(item["kind"], []).append(item["quote"])
    assert any("do not modify any files or data" in quote for quote in by_kind["explicit"])
    assert any("beyond what is needed to prove the vulnerability" in quote
               for quote in by_kind["explicit"])
    assert "rooted, jailbroken, or otherwise modified device" in by_kind["eligibility"][0]
    assert "2027" in by_kind["time"][0]
    record_constraints = constraints["record_constraints"]
    assert record_constraints and record_constraints[0]["not_a_policy_quote"] is True
    assert "unmodified device" in record_constraints[0]["constraint"]
    assert prov["record"]["policy_state"] == "bounded"
    assert prov["record"]["policy_constraints"]["purpose"] == constraints["purpose"]


def test_an_unknown_state_is_refused_rather_than_defaulting_to_allowed():
    """A state this code does not recognise is not evidence that the stage may run."""
    import apk_provenance

    for state in ("permitted", "bounded", "offline", "not_governed",
                  "offline_no_service_contact"):
        assert apk_provenance.policy_refusal(
            {"program": "p", "stage": "produce", "state": state}) is None, state
    for state in ("bounded-ish", "allowed", "unknown", None):
        refusal = apk_provenance.policy_refusal(
            {"program": "p", "stage": "produce", "state": state, "quote": None, "note": None})
        assert refusal is not None, state
        assert refusal[0] == "stage_silent_in_policy", state


def test_a_program_that_is_not_accepting_submissions_is_refused_before_its_stage():
    """Gojek's stage record permits produce, and that permission is not an open door."""
    path, _facts = signed("policy-closed.apk")
    body = refusals(run("--apk", path, "--program", "gojek", "--stage", "produce", "--json"))
    assert body["refusal"] == "program_not_accepting_submissions"
    assert "not accepting submissions" in body["detail"]


def test_grab_permits_produce_and_carries_its_own_closures_only():
    """Grab's closures are Frida and Appmon; the repack clause is Gojek's and must not
    be read into Grab, whose separate harness and store build are the record's own
    operational choices rather than a program prohibition."""
    path, _facts = signed("policy-grab.apk")
    prov = provenance(run("--apk", path, "--program", "grab", "--stage", "produce",
                          "--json", "--no-full-document"))
    policy = prov["policy"]
    assert policy["state"] == "permitted"
    assert policy["basis_strength"] == "explicit"
    assert policy["accepting_submissions"] is True
    constraints = policy["constraints"]
    runtime = [item for item in constraints["policy_quotes"] if item["kind"] == "runtime"]
    assert "Frida" in runtime[0]["quote"] and "Appmon" in runtime[0]["quote"]
    assert all(item["kind"] != "distribution" for item in constraints["policy_quotes"])
    assert any("no modified-APK" in line for line in constraints["absent_clauses"])
    assert constraints["record_constraints"]
    assert all(item["not_a_policy_quote"] is True for item in constraints["record_constraints"])


# ---------------------------------------------------------------------------
# A program whose policy permits automation: recorded at the stage the traffic
# happens, and with an asset list that decides which package a run is for
# ---------------------------------------------------------------------------
def _policy():
    import apk_provenance

    return apk_provenance.load_policy()


def test_amazonvrp_offline_stages_open_without_being_recorded_as_a_permission():
    """Unpacking and reading a package already in hand contacts no service.

    The program permits automated scanners against its service, with a rate
    ceiling. That sentence neither authorises an offline read nor forbids it, so
    the stage is recorded as offline_no_service_contact: open, and carrying no
    quote, because there is no sentence to quote.
    """
    import apk_provenance

    policy = _policy()
    for stage in ("unpack", "analyse"):
        record = apk_provenance.policy_for(policy, "amazonvrp", stage)
        assert record["state"] == "offline_no_service_contact", stage
        assert record["quote"] is None, stage
        assert apk_provenance.policy_refusal(record) is None, stage


def test_amazonvrp_produce_carries_the_policys_own_ceiling():
    import apk_provenance

    record = apk_provenance.policy_for(_policy(), "amazonvrp", "produce")
    assert record["state"] == "bounded"
    assert apk_provenance.policy_refusal(record) is None
    constraints = record["constraints"]
    assert "5 requests per second" in constraints["rate"]
    assert "amazonvrpresearcher_" in constraints["identification"]
    with open(os.path.join(BASE_DIR, "data", "policies", "amazonvrp.md"), encoding="utf-8") as handle:
        copy = handle.read()
    assert record["quote"] in copy
    for item in constraints["policy_quotes"]:
        assert item["quote"] in copy, item["quote"]


def test_a_package_the_record_does_not_list_is_refused_by_name():
    """The listed package is the asset; an older one with a similar name is not."""
    path, _facts = signed("amazon-lookalike.apk")
    body = refusals(run("--apk", path, "--program", "amazonvrp", "--stage", "analyse",
                        "--package", "com.amazon.mShop.android", "--json"))
    assert body["refusal"] == "package_not_a_listed_asset"
    assert "not one of the 31 packages" in body["detail"]


def test_a_run_that_does_not_name_its_package_is_refused():
    path, _facts = signed("amazon-unnamed.apk")
    body = refusals(run("--apk", path, "--program", "amazonvrp", "--stage", "analyse", "--json"))
    assert body["refusal"] == "package_not_named"


def test_a_non_production_asset_is_refused():
    import apk_provenance

    policy = {"programs": {"p": {"package_list_enforced": True, "package_ids": [
        {"id": "com.example.app", "production": False, "evidence": "listed as a beta build"}]}}}
    refusal = apk_provenance.asset_refusal(policy, "p", "com.example.app")
    assert refusal[0] == "asset_non_production_out_of_scope"
    assert "out of scope" in refusal[1]


def test_a_documented_experimental_asset_is_refused():
    import apk_provenance

    policy = {"programs": {"p": {"package_list_enforced": True, "package_ids": [
        {"id": "com.example.app", "documented_experimental": True}]}}}
    refusal = apk_provenance.asset_refusal(policy, "p", "com.example.app")
    assert refusal[0] == "asset_documented_experimental_out_of_scope"
    assert "no experimental warning" in refusal[1]


def test_a_record_that_does_not_enforce_a_package_list_keeps_its_old_behaviour():
    import apk_provenance

    policy = {"programs": {"p": {"package_ids": [{"id": "com.example.app"}]}}}
    assert apk_provenance.asset_refusal(policy, "p", "com.other.app") is None


def test_an_unknown_program_is_still_refused_with_no_record():
    import apk_provenance

    record = apk_provenance.policy_for(_policy(), "no-such-program", "analyse")
    refusal = apk_provenance.policy_refusal(record)
    assert refusal[0] == "stage_silent_in_policy"


def test_every_recorded_stage_state_is_one_the_gate_reads():
    import apk_provenance

    known = set(apk_provenance.STAGE_OPEN_STATES) | {"forbidden", "silent"}
    for handle, record in (_policy().get("programs") or {}).items():
        for stage, entry in (record.get("stages") or {}).items():
            assert entry.get("state") in known, (handle, stage, entry.get("state"))
