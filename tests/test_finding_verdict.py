# -*- coding: utf-8 -*-
"""A finding's verdict: three words, and each one carries what it rests on.

`confirmed`, `not confirmed`, `cannot determine`. A fourth word is refused rather than
stored, and each verdict carries its evidence, its asset and its reason - a verdict
without an asset is about nothing in particular, and a verdict without a reason is a
word.
"""
from __future__ import annotations

import pytest

from engine import finding_verdict as fv


def test_the_three_words_are_the_whole_vocabulary():
    assert fv.VERDICTS == ("confirmed", "not_confirmed", "cannot_determine")


def test_the_words_a_person_writes_are_stored_in_one_spelling():
    for typed, stored in (("confirmed", fv.CONFIRMED),
                          ("not confirmed", fv.NOT_CONFIRMED),
                          ("cannot determine", fv.CANNOT_DETERMINE),
                          ("can't determine", fv.CANNOT_DETERMINE)):
        record = fv.verdict(typed, asset="https://api.acme.test/", reason="r", evidence=["e"],
                       place="none" if stored == fv.CONFIRMED else "event")
        assert record["verdict"] == stored


def test_a_fourth_word_is_refused_and_both_vocabularies_are_named():
    with pytest.raises(fv.VerdictError) as raised:
        fv.verdict("likely", asset="a", reason="r", evidence=["e"], place="none")
    message = str(raised.value)
    assert "'likely'" in message
    assert "confirmed" in message and "cannot_determine" in message


def test_a_verdict_without_an_asset_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("confirmed", asset="  ", reason="r", evidence=["e"], place="none")


def test_a_verdict_without_a_reason_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("confirmed", asset="a", reason="", evidence=["e"], place="none")


def test_a_verdict_without_evidence_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("cannot determine", asset="a", reason="r", evidence=[], place="event")


def test_a_verdict_carries_the_asset_the_reason_and_the_evidence():
    record = fv.verdict("confirmed", asset="https://api.acme.test/",
                        reason="the response carried the header absent everywhere else",
                        evidence=[{"request": "GET /", "response": "HTTP/1.1 200"}],
                        place="none")
    assert record["asset"] == "https://api.acme.test/"
    assert record["evidence"]


def test_cannot_determine_is_not_a_failure_and_still_carries_evidence():
    record = fv.verdict("cannot determine", asset="a",
                        reason="the control could not be reached, so the absence proves nothing",
                        evidence=["the control request timed out"], place="arrival")
    assert record["verdict"] == fv.CANNOT_DETERMINE
    assert "control" in record["reason"]


def test_check_findings_names_the_position_and_the_problem():
    problems = fv.check_findings([
        {"record_type": "vulnerability", "verdict": "confirmed", "asset": "a",
         "reason": "r", "evidence": ["e"], "place": "none"},
        {"record_type": "vulnerability", "verdict": "probably", "asset": "", "reason": "",
         "evidence": [], "place": ""},
    ])
    assert any(problem.startswith("finding 2:") for problem in problems)
    assert not any(problem.startswith("finding 1:") for problem in problems)
    assert len(problems) == 5, "the bad word, the asset, the reason, the evidence and the place"


def test_an_empty_set_of_findings_has_no_problems():
    assert fv.check_findings([]) == []


# ------------------------------------------------- where it failed, beside the result


def test_a_verdict_without_a_place_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("cannot determine", asset="a", reason="r", evidence=["e"], place="")
    assert any("place" in problem for problem in fv.problems(
        {"record_type": "vulnerability", "verdict": "cannot determine", "asset": "a",
         "reason": "r", "evidence": ["e"]}))


def test_a_word_outside_the_place_vocabulary_is_refused_by_name():
    with pytest.raises(fv.VerdictError) as raised:
        fv.verdict("cannot determine", asset="a", reason="r", evidence=["e"], place="somewhere")
    assert "event" in str(raised.value) and "understanding" in str(raised.value)


def test_a_confirmed_verdict_cannot_carry_a_failure():
    with pytest.raises(fv.VerdictError):
        fv.verdict("confirmed", asset="a", reason="r", evidence=["e"], place="arrival")


def test_cannot_determine_must_say_where_it_failed():
    with pytest.raises(fv.VerdictError):
        fv.verdict("cannot determine", asset="a", reason="r", evidence=["e"], place="none")


def test_more_than_one_place_is_recorded_beside_the_primary():
    record = fv.verdict("cannot determine", asset="a", reason="r", evidence=["e"],
                        place="arrival", other_places=["understanding"])
    assert record["place"] == "arrival"
    assert record["other_places"] == ["understanding"]
    assert "did not arrive" in fv.reading(record) and "read wrongly" in fv.reading(record)


def test_a_place_repeated_as_a_secondary_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("not confirmed", asset="a", reason="r", evidence=["e"],
                   place="event", other_places=["event"])


def test_the_three_results_the_word_alone_collapsed_now_read_differently():
    absent = fv.verdict("not confirmed", asset="a", reason="the check ran", evidence=["e"],
                        place="event")
    never_arrived = fv.verdict("cannot determine", asset="a", reason="no reply", evidence=["e"],
                               place="arrival")
    misread = fv.verdict("cannot determine", asset="a", reason="read as out of scope",
                         evidence=["e"], place="understanding")
    sentences = {fv.reading(absent), fv.reading(never_arrived), fv.reading(misread)}
    assert len(sentences) == 3, sentences


# ------------------------------------- the claim vocabulary, and the two objects


def test_a_claim_is_supported_and_a_vulnerability_is_confirmed_and_they_are_not_one_word():
    claim_record = fv.claim("supported", asset="a", reason="r", evidence=["e"], place="none")
    assert claim_record["verdict"] == fv.CLAIM_SUPPORTED
    with pytest.raises(fv.VerdictError) as raised:
        fv.verdict("supported", asset="a", reason="r", evidence=["e"], place="none")
    assert "claim vocabulary" in str(raised.value)
    with pytest.raises(fv.VerdictError):
        fv.claim("confirmed", asset="a", reason="r", evidence=["e"], place="none")


def test_a_supported_claim_with_no_confirmed_vulnerability_keeps_both_words():
    """The claim is supported; nothing is confirmed. One word for both would lose that."""
    claim_record = fv.claim("supported", asset="https://api.acme.test/",
                            reason="the response supports the sentence the claim states",
                            evidence=["GET / -> 200"], place="none")
    vulnerability = fv.verdict("not confirmed", asset="https://api.acme.test/",
                               reason="no vulnerability is present at that endpoint",
                               evidence=["GET / -> 200 with no injectable parameter"],
                               place="event", other_places=["understanding"])
    record = fv.pair(vulnerability, claim_record)
    assert fv.pair_problems(record) == []
    assert record["claim"]["verdict"] == fv.CLAIM_SUPPORTED
    assert record["vulnerability"]["verdict"] == fv.NOT_CONFIRMED
    assert record["vulnerability"]["place"] == fv.PLACE_EVENT
    assert record["vulnerability"]["other_places"] == [fv.PLACE_UNDERSTANDING]
    assert fv.reading(record["claim"], claim=True).startswith("supported")
    assert fv.reading(record["vulnerability"]).startswith("not_confirmed: the event itself")


def test_a_confirmed_vulnerability_whose_broader_claim_is_not_supported():
    """The vulnerability is there; the sentence around it is wider than the evidence."""
    vulnerability = fv.verdict("confirmed", asset="https://api.acme.test/",
                               reason="the injection fired and returned the row",
                               evidence=["GET /search?q=1' -> SQL error and row"], place="none")
    claim_record = fv.claim("not supported", asset="https://api.acme.test/",
                            reason="the claim says every endpoint; one endpoint was shown",
                            evidence=["GET /search only"], place="understanding",
                            other_places=["arrival"])
    record = fv.pair(vulnerability, claim_record)
    assert fv.pair_problems(record) == []
    assert record["vulnerability"]["verdict"] == fv.CONFIRMED
    assert record["vulnerability"]["place"] == fv.PLACE_NONE
    assert record["claim"]["verdict"] == fv.CLAIM_NOT_SUPPORTED
    assert record["claim"]["place"] == fv.PLACE_UNDERSTANDING
    assert record["claim"]["other_places"] == [fv.PLACE_ARRIVAL]
    assert fv.reading(record["claim"], claim=True).startswith("not_supported: the evidence arrived")


def test_a_pair_reports_each_object_in_its_own_vocabulary():
    record = fv.pair({"record_type": "claim", "verdict": "supported", "asset": "a",
                      "reason": "r", "evidence": ["e"], "place": "none"}, None)
    problems = fv.pair_problems(record)
    assert any("claim vocabulary" in problem for problem in problems)


# ------------------------------------------- the kind of record, on the record itself


def test_a_vulnerability_record_says_it_is_one():
    record = fv.verdict("confirmed", asset="a", reason="r", evidence=["e"], place="none")
    assert record["record_type"] == fv.RECORD_VULNERABILITY


def test_a_claim_record_says_it_is_one():
    record = fv.claim("supported", asset="a", reason="r", evidence=["e"], place="none")
    assert record["record_type"] == fv.RECORD_CLAIM


def test_a_record_with_no_type_is_refused():
    record = fv.verdict("confirmed", asset="a", reason="r", evidence=["e"], place="none")
    del record["record_type"]
    assert any("what kind of record" in problem for problem in fv.problems(record))


def test_a_record_whose_type_and_words_disagree_is_refused():
    claim_record = fv.claim("supported", asset="a", reason="r", evidence=["e"], place="none")
    claim_record["record_type"] = fv.RECORD_VULNERABILITY
    problems = fv.problems(claim_record, claim=True)
    assert any("is being read as" in problem for problem in problems), problems
    # And a claim word inside a record that calls itself a vulnerability is refused too.
    mixed = dict(claim_record, record_type=fv.RECORD_VULNERABILITY)
    assert any("claim vocabulary" in problem for problem in fv.problems(mixed))


def test_a_record_with_no_place_reads_as_unknown_not_as_no_failure():
    legacy = {"record_type": "vulnerability", "verdict": "not_confirmed", "asset": "a",
              "reason": "r", "evidence": ["e"]}
    assert fv.place_of(legacy) == fv.PLACE_UNKNOWN
    assert fv.place_of({"place": "arrival"}) == fv.PLACE_ARRIVAL


# ---------------------------------------- the rejections, each with its reason


def test_a_result_that_is_not_confirmed_cannot_carry_no_failure():
    """`none` says nothing failed, and a result that did not settle the claim failed."""
    for word in ("not_confirmed", "cannot_determine"):
        with pytest.raises(fv.VerdictError) as raised:
            fv.verdict(word, asset="a", reason="r", evidence=["e"], place="none")
        assert "cannot carry the place" in str(raised.value)
        assert "the failure has to be named" in str(raised.value)
    for word in ("not_supported", "cannot_determine"):
        with pytest.raises(fv.VerdictError) as raised:
            fv.claim(word, asset="a", reason="r", evidence=["e"], place="none")
        assert "the failure has to be named" in str(raised.value)


def test_a_confirmed_or_supported_result_cannot_carry_a_failure():
    for word in ("event", "arrival", "understanding"):
        with pytest.raises(fv.VerdictError) as raised:
            fv.verdict("confirmed", asset="a", reason="r", evidence=["e"], place=word)
        assert "no step failed" in str(raised.value)
        with pytest.raises(fv.VerdictError) as raised:
            fv.claim("supported", asset="a", reason="r", evidence=["e"], place=word)
        assert "no step failed" in str(raised.value)


def test_a_claim_record_carrying_a_vulnerability_word_is_refused_by_its_type():
    record = {"record_type": "claim", "verdict": "confirmed", "asset": "a", "reason": "r",
              "evidence": ["e"], "place": "none"}
    problems = fv.problems(record, claim=True)
    assert any("which is the vulnerability vocabulary" in problem for problem in problems), problems


def test_a_vulnerability_record_carrying_a_claim_word_is_refused_by_its_type():
    record = {"record_type": "vulnerability", "verdict": "supported", "asset": "a",
              "reason": "r", "evidence": ["e"], "place": "none"}
    problems = fv.problems(record)
    assert any("which is the claim vocabulary" in problem for problem in problems), problems


def test_an_old_record_with_no_place_reads_as_unknown_and_is_not_counted_as_no_failure():
    legacy = {"record_type": "vulnerability", "verdict": "not_confirmed", "asset": "a",
              "reason": "r", "evidence": ["e"]}
    assert fv.place_of(legacy) == fv.PLACE_UNKNOWN
    assert fv.PLACE_UNKNOWN not in fv.PLACES, "unknown is missing information, not a fifth place"
    counted = fv.tally([legacy,
                        fv.verdict("confirmed", asset="a", reason="r", evidence=["e"],
                                   place="none"),
                        fv.verdict("cannot determine", asset="a", reason="r", evidence=["e"],
                                   place="arrival")])
    assert counted["none"] == 1
    assert counted["arrival"] == 1
    assert counted["unknown"] == 1
    assert counted["counted"] == 2 and counted["total"] == 3


# ------------------------------------------- the four strings, and nothing beside them


def test_the_four_place_strings_are_the_ones_the_record_stores():
    assert fv.PLACES == ("event", "arrival", "understanding", "none")
    for word, place in ((fv.CONFIRMED, "none"), (fv.NOT_CONFIRMED, "event")):
        record = fv.verdict(word, asset="a", reason="r", evidence=["e"], place=place)
        assert record["place"] == place
    record = fv.claim("supported", asset="a", reason="r", evidence=["e"], place="none")
    assert record["place"] == "none"


def test_no_alias_for_a_place_is_accepted():
    for alias in ("no failure", "no_failure", "event_not_established", "the event", "gap",
                  "late", "interpretation", "scope"):
        with pytest.raises(fv.VerdictError):
            fv.normalise_place(alias)


def test_the_primary_place_is_stored_once_and_not_repeated_in_the_rest():
    record = fv.verdict("cannot determine", asset="a", reason="r", evidence=["e"],
                        place="arrival", other_places=["understanding", "event"])
    assert record["place"] == "arrival"
    assert record["other_places"] == ["understanding", "event"]
    assert record["place"] not in record["other_places"]
