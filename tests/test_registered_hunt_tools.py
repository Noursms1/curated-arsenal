"""The three hunt tools are registered, and their declared limits are in the record.

A tool whose limits live only in its author's memory is a tool that gets run by
somebody else without them. These tests hold the limits where a reader of the
registry will meet them: in the tool's own description, next to its name.
"""

import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = {t["id"]: t for t in json.load(open(os.path.join(ROOT, "data", "tools.json")))["tools"]}

LIMITS = {
    "surface_map": ["read-only", "state-changing method is never sent", "values never leave the response",
                    "rate-limit signal stops the whole host"],
    "passive_enum": ["passive sources only", "one root request per resolving host", "no flag exists that adds a path",
                     "estate-wide rate"],
    "binding_map": ["zero network requests", "not recovered", "string literal"],
}


def test_all_three_are_registered_as_canonical_tools():
    for tool_id in LIMITS:
        assert tool_id in TOOLS, "%s is not in the registry" % tool_id
        assert TOOLS[tool_id]["merge_status"] == "canonical"
        assert os.path.isfile(os.path.join(ROOT, TOOLS[tool_id]["file_path"]))


def test_each_declares_its_limits_in_its_own_description():
    for tool_id, phrases in LIMITS.items():
        description = TOOLS[tool_id]["description"]
        for phrase in phrases:
            assert phrase in description, "%s does not declare %r" % (tool_id, phrase)


def test_the_enumerators_cost_is_part_of_its_description():
    """A tool that got a user's access blocked has that in the record a caller reads first."""
    description = TOOLS["passive_enum"]["description"]
    assert "temporary block" in description
    assert "no significant traffic" in description


def test_each_has_a_review_that_says_what_it_was_checked_against():
    for tool_id in LIMITS:
        path = os.path.join(ROOT, TOOLS[tool_id]["review_path"])
        assert os.path.isfile(path), "%s has no review" % tool_id
        text = open(path, encoding="utf-8").read()
        assert "Declared limits" in text
        assert "Where it can mislead" in text
