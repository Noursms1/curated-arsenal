# -*- coding: utf-8 -*-
"""Two shapes the keyword reader got wrong, from the 30-program test set.

A false block refuses a customer's legitimate work, so it costs what a false permit costs.
The survey's rows gave both shapes: `unico_idtech`, whose ban is qualified by a rate and is
therefore a limit; and `okg`, whose matched line is a list item with no predicate, which is
not a rule at all. The fragment case also covers the dangerous direction - a list item read
as a permission - which is the same defect as silence read as a yes, one layer down.
"""
from __future__ import annotations

from engine import program_matrix, program_rules


def _read(text):
    return program_rules.check(text, None, program_rules.CLASS_AUTOMATED, profile={})


def test_a_list_item_is_not_a_prohibition():
    """okg: "Reports from automated tools or scanners" - a category, not a rule."""
    result = _read("Reports from automated tools or scanners")
    assert result["status"] != "blocked", result
    reading = result["automation_reading"]
    assert reading["value"] == "unstated", reading
    assert reading.get("not_a_rule") is True, reading


def test_a_list_item_is_not_a_permission_either():
    """ui: "An automated scanner result." - a noun phrase read as a yes."""
    result = _read("An automated scanner result.")
    assert result["status"] != "allowed", result
    assert result["automation_reading"]["value"] == "unstated", result


def test_a_relative_clause_without_a_main_verb_is_a_fragment():
    """stellar: a bullet whose only verb sits inside "that generates"."""
    result = _read("Automated scanning or fuzzing that generates significant traffic "
                   "against production services")
    assert result["status"] != "allowed", result
    assert result["automation_reading"].get("not_a_rule") is True, result


def test_the_fragment_reason_is_distinguishable_from_plain_silence():
    fragment = _read("An automated scanner result.")["automation_reading"]
    silent = _read("Please keep your traffic reasonable.")["automation_reading"]
    assert fragment["value"] == silent["value"] == "unstated"
    assert fragment["reason"] != silent["reason"]
    assert "fragment" in fragment["reason"], fragment
    # The property, not a phrase: the silent reason must say the policy was read and that
    # it neither forbids nor permits, so the next wording change does not break a test that
    # is really about telling the two reasons apart.
    assert silent.get("silent_policy") is True, silent
    assert silent["policy_mentions_automation"] is False, silent
    lowered = silent["reason"].lower()
    assert "read" in lowered, silent
    assert "forbid" in lowered and "permit" in lowered, silent


def test_a_prohibition_qualified_by_a_rate_is_a_limit_not_a_ban():
    """unico_idtech: refusing this refuses work the program permits at a sane rate."""
    result = _read("Do not use scanners or automated tools at a rate that could degrade "
                   "the service.")
    assert result["status"] == "allowed", result
    reading = result["automation_reading"]
    assert reading["value"] == "allowed", reading
    assert reading.get("limit_only") is True, reading
    assert result.get("rate_condition"), result
    assert "rate" in result["message"].lower(), result


def test_a_ban_on_the_harmful_use_is_still_a_ban():
    """paypal: harm in the sentence, no rate in it. A ban on harm is a ban."""
    result = _read("No Automated Scanning: Automated tools or scripts designed to overload "
                   "our infrastructure, or services are not permitted for use in testing.")
    assert result["status"] == "blocked", result
    assert result["automation_reading"]["value"] == "restricted", result


def test_a_real_permission_still_permits():
    result = _read("Automated scanning is welcome. Stay under 5 requests per second.")
    assert result["status"] == "allowed", result
    assert result["automation_reading"]["value"] == "allowed", result


def test_a_real_prohibition_still_forbids():
    result = _read("DO NOT use automated tools or scanners. Reports as such will be closed "
                   "as N/A.")
    assert result["status"] == "blocked", result
    assert result["automation_reading"]["value"] == "restricted", result


def test_the_guard_never_turns_a_question_into_a_permission():
    """The direction rule: nothing here may read a fragment or silence as a yes."""
    for text in ("An automated scanner result.",
                 "Reports from automated tools or scanners",
                 "Please keep your traffic reasonable."):
        reading = program_matrix.automation_reading(text, _read(text))
        assert reading["value"] != "allowed", (text, reading)


# ------------------------------------------------------------- the list a fragment sits in
LIST = """Awards

The following are not eligible for a reward:

- Reports from automated tools or scans.
- Missing security headers.
"""


def test_a_list_item_is_read_with_its_lead_in():
    """Six of the survey's rows are this shape: an item under a rule about reports."""
    result = _read(LIST)
    reading = result["automation_reading"]
    assert reading["value"] == "unstated", reading
    assert reading["list_rule"]["kind"] == "submission", reading
    assert "not eligible" in reading["list_rule"]["quote"], reading


def test_a_lead_in_does_not_become_a_stance():
    """The lead-in says what kind of rule the item belongs to, not whether testing is allowed."""
    result = _read(LIST)
    assert result["status"] != "allowed", result
    assert result["automation_reading"]["value"] == "unstated", result


def test_an_unreadable_list_says_so_rather_than_adopting_a_heading():
    orphan = "Testing rules apply.\n\n- Reports from automated tools or scans.\n"
    reading = _read(orphan)["automation_reading"]
    assert reading["value"] == "unstated", reading
    assert "list_unresolved" in reading, reading
    assert "cannot be read" in reading["list_unresolved"], reading


def test_the_report_quality_condition_quotes_the_lead_in():
    """The submission reading recovers the six by quoting the rule they sit under."""
    from engine import program_brief

    conditions = program_brief.submission_conditions(
        program_brief.load_patterns() if hasattr(program_brief, "load_patterns") else
        __import__("json").load(open("config/program_brief.json")), LIST)
    ids = [row["id"] for row in conditions]
    # The lead-in matches the eligibility group, which is the right home for it: the rule
    # is about what is eligible for a reward, and the item is one of its instances.
    assert "eligibility" in ids, conditions
    row = [r for r in conditions if r["id"] == "eligibility"][0]
    assert "not eligible" in (row["quote"] or ""), row
