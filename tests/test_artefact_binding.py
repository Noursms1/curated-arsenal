"""Binding: the verdict, the refusal, and the sentence the bundle has to carry.

The distinction these tests hold is the one the ADR draws: a match is `bound`,
a contradiction is `refused`, and not knowing is `cannot_determine`, which is
allowed only when the caller asks for a weaker basis in the request.
"""

import pytest

from engine import binding

RECORD = {
    "artefact_id": "art_1",
    "sha256": "a" * 64,
    "provenance": "hunter_upload",
    "provenance_strength": "weak",
    "detected_type": "apk_or_zip",
}

IDENTITY = {
    "state": "ok",
    "package": "com.example.app",
    "version_name": "1.2.3",
    "version_code": 42,
    "signing": {"scheme": "v1", "certificate_sha256": "b" * 64},
}

REFERENCE = {"package": "com.example.app", "signing_certificate_sha256": "b" * 64}


def test_a_matching_package_and_certificate_is_bound():
    verdict = binding.bind(RECORD, IDENTITY, REFERENCE)

    assert verdict["verdict"] == "bound"
    assert verdict["reason"] == "certificate_matched"
    assert verdict["allowed"] is True
    assert binding.require(verdict) is verdict
    assert binding.bundle_sentence(verdict) is None


def test_a_package_match_alone_is_bound_and_says_which_claim_it_is():
    verdict = binding.bind(RECORD, IDENTITY, {"package": "com.example.app"})

    assert verdict["verdict"] == "bound"
    assert verdict["basis"] == "package"


def test_a_different_package_is_refused_before_provisioning():
    verdict = binding.bind(RECORD, IDENTITY, {"package": "com.other.app"})

    assert verdict["verdict"] == "refused"
    assert verdict["reason"] == "package_mismatch"
    assert verdict["allowed"] is False
    with pytest.raises(binding.BindingRefused):
        binding.require(verdict)


def test_a_different_signing_certificate_is_refused_even_when_the_package_matches():
    verdict = binding.bind(RECORD, IDENTITY, {"package": "com.example.app",
                                             "signing_certificate_sha256": "c" * 64})

    assert verdict["verdict"] == "refused"
    assert verdict["reason"] == "certificate_mismatch"
    assert verdict["allowed"] is False


def test_a_reference_with_no_known_good_value_is_cannot_determine_and_refused_by_default():
    verdict = binding.bind(RECORD, IDENTITY, {})

    assert verdict["verdict"] == "cannot_determine"
    assert verdict["reason"] == "no_known_good_reference"
    assert verdict["allowed"] is False
    with pytest.raises(binding.BindingRefused):
        binding.require(verdict)


def test_the_weaker_basis_is_allowed_only_when_the_caller_asks_for_it():
    verdict = binding.bind(RECORD, IDENTITY, {}, allow_unverified=True)

    assert verdict["verdict"] == "cannot_determine"
    assert verdict["allowed"] is True
    assert verdict["basis"] == "uploaded_artefact"
    assert "not proven to be the program's application" in binding.bundle_sentence(verdict)


def test_an_identity_that_could_not_be_read_never_reads_as_a_match():
    identity = {"state": "cannot_determine", "reason": "manifest_not_parsed", "signing": None}

    refused = binding.bind(RECORD, identity, REFERENCE)
    allowed = binding.bind(RECORD, identity, REFERENCE, allow_unverified=True)

    assert refused["verdict"] == "cannot_determine"
    assert refused["reason"] == "identity_cannot_determine"
    assert refused["allowed"] is False
    assert allowed["allowed"] is True
    assert allowed["basis"] == "uploaded_artefact"


def test_identity_that_has_not_run_is_a_refusal_to_proceed_not_an_unknown_artefact():
    verdict = binding.bind(RECORD, None, REFERENCE)

    assert verdict["verdict"] == "cannot_determine"
    assert verdict["reason"] == "identity_not_extracted"
    assert verdict["allowed"] is False


def test_a_certificate_the_artefact_does_not_carry_is_not_a_mismatch():
    identity = dict(IDENTITY, signing={"scheme": "v2_or_later", "certificate_sha256": None})

    verdict = binding.bind(RECORD, identity, REFERENCE)

    assert verdict["verdict"] == "cannot_determine"
    assert verdict["reason"] == "certificate_not_extracted"
    assert verdict["allowed"] is False


def test_a_file_target_is_bound_by_its_hash_and_named_that_way():
    record = dict(RECORD, detected_type="pdf")
    identity = {"state": "not_applicable", "reason": "no_identity_fields_for_this_type"}

    verdict = binding.bind(record, identity, None)

    assert verdict["verdict"] == "bound"
    assert verdict["basis"] == "hash_only"
    assert "hash alone" in binding.bundle_sentence(verdict)


def test_the_verdict_carries_the_artefact_it_was_about():
    verdict = binding.bind(RECORD, IDENTITY, REFERENCE)

    assert verdict["artefact"]["artefact_id"] == "art_1"
    assert verdict["artefact"]["provenance_strength"] == "weak"
    assert verdict["identity"]["package"] == "com.example.app"
