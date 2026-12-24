# -*- coding: utf-8 -*-
"""The pre-scan card and the run path read one policy the same way.

Airtable's policy says "Feel free to use security scanners, but please don't copy-paste
their output into our program without additional insight." The run path's reader found
that permission and quoted it; the card said "not stated in this program's policy" about
the same sentence. Two answers to one question, on the surface a person reads before
deciding whether to run at all.

The card no longer answers that question itself. `program_brief.automation_answer` takes
the verdict the run gate acts on and the sentence `program_matrix.automation_reading`
reads out of the policy, and the card shows them. These tests hold the two surfaces
together: the same permission, the same sentence, and never a card that permits a run the
gate refuses or refuses one it allows.
"""
from __future__ import annotations

import glob
import os


from engine import policy_read, program_brief, program_matrix, program_profiles, program_rules

BASE_DIR = program_brief.BASE_DIR
POLICY_DIR = os.path.join(BASE_DIR, "data", "policies")

# Airtable's own sentence, as the program published it. The program has no profile in
# config/program_profiles.json, which is the state the defect was found in.
AIRTABLE_POLICY = """Airtable Bug Bounty Program

# Rules of engagement

Feel free to use security scanners, but please don't copy-paste their output into our program without additional insight.

## Out of scope

- Missing security headers.
- Open redirects on their own.
"""

AIRTABLE_SENTENCE = (
    "Feel free to use security scanners, but please don't copy-paste their output into our "
    "program without additional insight.")

PERMITTING = ("allowed", "needs_validation")

# Texts that reach the two surfaces in different directions: a permission the keyword
# rules in program_rules.json do not match, a prohibition they do match, a sentence that
# refuses only what automated output produces, a policy that is silent, and one that
# states a prohibition in words only the brief's own sections know.
SYNTHETIC = [
    AIRTABLE_POLICY,
    "Automated scanning is welcome. Stay under 5 requests per second.",
    "DO NOT use automated tools or scanners. Reports as such will be closed as N/A.",
    "Scanning is strictly prohibited.",
    "Sending reports from automated tools without verifying them will immediately "
    "disqualify the report.",
    "Reports are reviewed within two business days.",
    "Limited usage of automated scanners/tools is allowed with the User-Agent applied.",
    "Scanners/tools must be configured to not send more than 5 requests per second.",
]


def _item(brief):
    for item in brief["items"]:
        if item["id"] == "automated_scanning":
            return item
    raise AssertionError("no automated_scanning line on the card")


def _both_surfaces(text, handle=None):
    """The card and the run gate, from one text, the way the app builds them."""
    profile = program_profiles.get_profile(handle) if handle else None
    verdict = program_rules.check(text, [], program_rules.CLASS_AUTOMATED,
                                  profile=profile, handle=handle)
    brief = program_brief.build(text, [], handle=handle, profile=profile, verdict=verdict)
    reading = program_matrix.automation_reading(text, verdict, handle=handle)
    return verdict, brief, reading


def _corpus():
    """Every policy this repository carries, plus the texts above.

    The stored policies are the ones the profiles were read from, so they are the
    programs where the card has the most to say; the synthetic texts are the shapes a
    policy takes, including the one the defect was reported on.
    """
    rows = [(open(path, encoding="utf-8").read(), os.path.basename(path)[:-3])
            for path in sorted(glob.glob(os.path.join(POLICY_DIR, "*.md")))]
    rows.extend((text, None) for text in SYNTHETIC)
    return rows


# ------------------------------------------------------------ the reported defect
def test_the_card_shows_the_permission_the_run_path_read():
    """The card and the run path answer airtable's sentence the same way.

    This is the reported defect: the reader returned `allowed` and quoted the sentence,
    and the card said the policy was silent about automation.
    """
    reader = policy_read.PolicyRead(program="airtable", text=AIRTABLE_POLICY)
    item = reader.item("automated_testing")
    reading = reader.reading()

    assert reader.verdict()["status"] == "allowed"
    assert reading["value"] == "allowed"
    assert item["state"] == "allowed", item
    assert item["headline"] == "allowed by this program's policy"
    # The same sentence, not a summary of it and not a different one.
    assert item["quote"] == AIRTABLE_SENTENCE
    assert reading["quote"] == AIRTABLE_SENTENCE
    assert item["reading"]["quote"] == AIRTABLE_SENTENCE
    # And which reading it came from, so a record can say what it stood on.
    assert item["reading"]["reader"] == program_matrix.READER_VERSION
    assert item["reading"]["state"] == "permits"


def test_the_card_and_the_run_path_agree_on_whether_a_run_may_start():
    """No policy is permitted on one surface and refused on the other.

    The card is a reading aid and the gate is the authority, but a person reads the card
    first. A card that says "not stated" about a program the run path permits, or
    "allowed" about one it refuses, is the same defect from either side.
    """
    disagreements = []
    for text, handle in _corpus():
        verdict, brief, reading = _both_surfaces(text, handle)
        item = _item(brief)
        card_runs = item["state"] in PERMITTING
        gate_runs = verdict.get("status") == "allowed"
        if card_runs != gate_runs:
            disagreements.append((handle or text[:40], verdict.get("status"),
                                  item["state"], reading.get("value")))
    assert not disagreements, disagreements


def test_a_permitted_program_carries_the_readers_sentence_on_the_card():
    """Where the run path permits a program, the card quotes the sentence it read.

    A permission with no sentence behind it is the assertion this card exists to avoid,
    and a permission with a different sentence is the disagreement it exists to prevent.
    """
    missing = []
    for text, handle in _corpus():
        verdict, brief, reading = _both_surfaces(text, handle)
        if verdict.get("status") != "allowed":
            continue
        item = _item(brief)
        quote = reading.get("quote")
        shown = " ".join(str(item.get("quote") or "").split())
        entries = [" ".join(str(entry.get("quote") or "").split())
                   for entry in item.get("quotes") or ()]
        if quote and not any(" ".join(str(quote).split()) in entry
                             for entry in [shown] + entries):
            missing.append((handle or text[:40], quote[:60], shown[:60]))
    assert not missing, missing


def test_the_card_never_permits_what_the_run_gate_refuses():
    """The dangerous direction, on its own: a card that permits a refused program."""
    for text, handle in _corpus():
        verdict, brief, _reading = _both_surfaces(text, handle)
        if verdict.get("status") == "allowed":
            continue
        item = _item(brief)
        assert item["state"] not in PERMITTING, (handle or text[:40], verdict.get("status"),
                                                 item["state"])


def test_a_per_asset_instruction_stays_on_the_gate_line():
    """The card's line is about the program's policy, not about one asset's instruction.

    A policy that permits automated scanning and an asset that forbids it is a refused
    run under a permitting policy: the gate line carries the refusal and quotes the
    instruction, and the policy line does not turn into a program-wide prohibition.
    """
    brief = program_brief.build("Automated scanning is welcome.",
                                ["No automated scanners on this asset."])
    assert brief["gate"]["status"] == "blocked"
    assert brief["gate"]["source"] == "asset instruction"
    assert _item(brief)["state"] == "allowed"


def test_the_card_line_names_the_reader_that_produced_it():
    """A verdict that does not name its reader is an assertion. The card names it."""
    for text, handle in _corpus():
        _verdict, brief, reading = _both_surfaces(text, handle)
        item = _item(brief)
        assert item["reading"]["reader"] == program_matrix.READER_VERSION
        assert item["reading"]["state"] == program_matrix.state_of(reading)
