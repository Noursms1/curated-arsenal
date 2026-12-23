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
                     "estate-wide rate", "73 requests across 75 hosts", "rate instruction"],
    "binding_map": ["zero network requests", "not recovered", "string literal"],
    "scope_read": ["zero network requests", "not found", "not evidence the program has no rate rule elsewhere"],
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
    """A tool that got a user's access blocked has that in the record a caller reads first.

    The numbers are the point, not the anecdote: a caller deciding whether to run it
    needs to know what it sent, over how long, before the block - not that a block
    happened once to somebody.
    """
    description = TOOLS["passive_enum"]["description"]
    assert "temporary block" in description
    assert "no significant traffic" in description
    assert "73 requests across 75 hosts" in description
    assert "six minutes" in description
    assert "rate instruction" in description
    review = open(os.path.join(ROOT, TOOLS["passive_enum"]["review_path"]), encoding="utf-8").read()
    assert "73 requests across 75 hosts" in review
    assert "rate instruction" in review


OUTPUT_CLASS = {
    "surface_map": "authorization_two_account",
    "passive_enum": "none of the library's classes",
    "binding_map": "none of the library's classes",
}


def test_each_states_its_output_class_where_a_reader_meets_it():
    """What a tool produces is a decision, and it is written where the decision is read."""
    for tool_id, phrase in OUTPUT_CLASS.items():
        description = TOOLS[tool_id]["description"]
        assert "Output class" in description, tool_id
        assert phrase in description, tool_id
        review = open(os.path.join(ROOT, TOOLS[tool_id]["review_path"]), encoding="utf-8").read()
        assert "**Output class:**" in review, tool_id
        assert phrase in review, tool_id


def test_the_declared_class_is_the_one_the_filter_can_read():
    """A class the library does not know would read as a pass everywhere, so it is checked here.

    Two of the three produce no reportable class at all: an inventory of hosts and
    a map of where a bundle reads its values are not findings. Since 2026-12-23
    they say so themselves - each carries `emits_no_findings` - so the filter
    passes them by the rule written for that case rather than parking them on a
    decision nobody could ever make for them.
    """
    from engine import class_filter

    row = class_filter.load_declarations()["tools"].get("surface_map")
    assert row, "surface_map is declared, so a program's policy can clear it"
    assert row["action"] == "read"
    assert row["output_classes"] == ["authorization_two_account"]
    assert set(row["output_classes"]) <= set(class_filter.declared_classes())
    assert class_filter.decide("surface_map", [])["decision"] == class_filter.PASSES
    for tool_id in ("passive_enum", "binding_map"):
        declared = class_filter.load_declarations()["tools"][tool_id]
        assert declared["emits_no_findings"] is True, tool_id
        assert not declared.get("output_classes"), tool_id
        decision = class_filter.decide(tool_id, [])
        assert decision["decision"] == class_filter.PASSES, tool_id
        assert decision["emits_no_findings"] is True, tool_id



def test_each_has_a_review_that_says_what_it_was_checked_against():
    for tool_id in LIMITS:
        path = os.path.join(ROOT, TOOLS[tool_id]["review_path"])
        assert os.path.isfile(path), "%s has no review" % tool_id
        text = open(path, encoding="utf-8").read()
        assert "Declared limits" in text
        assert "Where it can mislead" in text


# ---------------------------------------------------------------- the gate
def test_the_gate_refuses_each_hunt_tool_and_not_merely_sees_it(client, auth, monkeypatch):
    """Registered is not the same as governed.

    A tool that reaches the policy gate but is never refused by it is the same class
    of defect as a check that compares a file to itself. So each of the three is put
    through the same end-to-end refusal an old tool gets: a program whose own words
    forbid automated tools, a run against an in-scope target, and a 403 that quotes
    the program's sentence.
    """
    from app import runner
    from engine import hackerone_api, program_rules
    from engine.hackerone_api import ProgramScope
    from engine.scope import Asset

    policy = ("Do's\n- Test accounts you own.\n\nDon'ts\n"
              "- DO NOT use automated tools or scanners. Reports as such will be closed as N/A.\n")
    scope = ProgramScope(program="vimeo", assets=[Asset("wildcard", "vimeo.com")], out_of_scope=[],
                         fetched_at="2026-12-16T00:00:00.000Z", details={"policy": policy})
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", lambda p, u, t, **k: scope)
    monkeypatch.setattr(runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1})

    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    for tool_id, args in (("surface_map", ["https://www.vimeo.com"]),
                          ("passive_enum", ["https://www.vimeo.com"]),
                          ("binding_map", ["https://www.vimeo.com"])):
        assert program_rules.tool_class(tool_id) == program_rules.CLASS_AUTOMATED, tool_id
        response = client.post("/api/run_tool/%s" % tool_id,
                               json={"program": "vimeo", "scope_mode": "program", "args": args},
                               headers=headers)
        assert response.status_code == 403, "%s was not refused: %s" % (tool_id, response.get_data(as_text=True))
        detail = response.get_json()["error"]
        assert detail["detail"]["reason"] == "program_rule_forbidden", tool_id
        assert "DO NOT use automated tools or scanners" in detail["message"], tool_id

def test_the_offline_reader_is_classified_offline_and_not_refused_by_the_gate():
    """A tool that makes no request has nothing to refuse.

    The three network tools above must be refused by the gate. This one reads saved
    files, so refusing it would be a gate firing on a tool that cannot reach a target;
    what matters is that its class comes from the config file rather than from its name.
    """
    from engine import program_rules

    assert program_rules.tool_class("scope_read") == program_rules.CLASS_OFFLINE
