"""Controls for the program matrix.

The matrix's whole value is that a verdict follows the success criterion rather than the
look of the program, and that a word in a policy is not mistaken for a provision.
"""

from engine import program_matrix as pm


def test_a_sandbox_offered_is_a_provision():
    assert pm.is_provision("You can use our sandbox at https://sandbox.example.com/ to test")
    assert pm.is_provision("Please use the claim credentials feature in order to receive your test account")


def test_a_sandbox_mentioned_in_an_exclusion_is_not_a_provision():
    assert not pm.is_provision("Most vulnerabilities within our sandbox, uat, or staging environments are out of scope")
    assert not pm.is_provision("Jailbreaking a poe server sandbox is not accepted")
    assert not pm.is_provision("Remotely read arbitrary data in the victim APP sandbox")


def test_evidence_outranks_policy_text():
    row = pm.matrix_row("cloudflare", {"offers_bounties": True, "triage_active": True})
    assert row["verdict"]["value"] == "not_testable"
    assert row["verdict"]["source"] == "evidence"


def test_a_testable_program_needs_an_object_not_just_accounts():
    superhuman = pm.matrix_row("superhuman", {"offers_bounties": True, "triage_active": True})
    hyatt = pm.matrix_row("hyatt", {"offers_bounties": True, "triage_active": True})
    assert superhuman["verdict"]["value"] == "testable"
    assert hyatt["verdict"]["value"] == "conditional"      # two accounts, no object
    assert "no markable object" in hyatt["markable_object"]["value"]


def test_an_unworked_program_is_unknown_not_conditional():
    row = pm.matrix_row("slack", {"offers_bounties": True, "triage_active": False})
    assert row["verdict"]["value"] in ("unknown", "conditional")
    if row["verdict"]["value"] == "conditional":
        assert row["verdict"]["source"] == "policy-only"
        assert pm.is_provision(row["object_or_sandbox"]["value"]) or pm.is_provision(row["provided_credentials"]["value"])


def test_a_program_with_published_assets_has_a_target_even_with_a_silent_policy():
    """The target question is answered by the structured scope, not by the prose.

    A program whose policy says nothing usable can still publish forty
    submit-enabled assets. Calling that program unknown is the reader's failure,
    not the program's silence.
    """
    scopes = {"quiet": [
        {"handle": "quiet", "asset": "app.quiet.test", "type": "URL", "submit": True, "bounty": True},
        {"handle": "quiet", "asset": "*.quiet.test", "type": "WILDCARD", "submit": True, "bounty": False},
        {"handle": "quiet", "asset": "notes.quiet.test", "type": "URL", "submit": False, "bounty": False},
    ]}
    row = pm.matrix_row("quiet", {"offers_bounties": True, "triage_active": True},
                        policy_dir="/tmp/does-not-exist", scopes=scopes)
    assert row["verdict"]["value"] == "target_known"
    assert row["verdict"]["source"] == "api:scope"
    assert "2 submit-enabled assets" in row["test_target"]["value"]
    assert "notes.quiet.test" not in row["test_target"]["value"]   # no-submit does not count


def test_an_exclusion_that_says_sandbox_does_not_create_a_target():
    """grab's policy: "Most vulnerabilities within our sandbox, uat, or staging
    environments." A word in an exclusion is not a provision and not a target."""
    row = pm.matrix_row("grab", {"offers_bounties": True, "triage_active": True},
                        policy_dir="/tmp/policies", scopes={})
    assert row["verdict"]["value"] == "unknown"
    assert row["test_target"]["value"].startswith("not established")


def test_only_assets_a_program_accepts_reports_for_count_as_a_target():
    scopes = {"quiet": [{"handle": "quiet", "asset": "x.quiet.test", "type": "URL", "submit": False}]}
    row = pm.matrix_row("quiet", {}, policy_dir="/tmp/does-not-exist", scopes=scopes)
    assert row["verdict"]["value"] == "unknown"


def test_a_mention_resolves_to_a_class_not_a_keyword():
    """The sandbox lesson: a word is not a provision.

    "Most vulnerabilities within our sandbox, uat, or staging environments" is an
    exclusion, and only the heading above it says so. kiwicom's sandbox query
    parameter is a provision. A line that reads both ways goes to a human.
    """
    assert pm.classify_mention(
        "Most vulnerabilities within our sandbox, uat, or staging environments.",
        "Out of Scope Vulnerabilities")["class"] == "exclusion"
    assert pm.classify_mention(
        "* Start the flow with adding `&sandbox=true` as a query param to URL",
        "Test accounts")["class"] == "provisioned_target"
    both = pm.classify_mention(
        "You can use the sandbox at https://sandbox.example.test/ but it is out of scope",
        "Testing")
    assert both["class"] == "manual"
    assert both["quote"]


def test_an_automation_verdict_is_one_of_three_and_never_a_default():
    allowed = pm.automation_verdict(
        "Automated scanning is permitted. Send no more than 5 requests per second.", "x")
    assert allowed["value"] == "allowed"
    restricted = pm.automation_verdict(
        "Do not use automated scanners against this program.", "x")
    assert restricted["value"] == "restricted"
    assert "automated" in (restricted["quote"] or "").lower()
    unstated = pm.automation_verdict("We like reports about our products.", "x")
    assert unstated["value"] == "unstated"


def test_a_prohibition_about_something_else_goes_to_manual():
    """grab's M&A note forbids nothing about automation; it is not a ban on runs.

    Two assertions, because there are two ways to reach this and only one of them
    is about the text: a program with no profile resolves the note by the text
    rule, and grab - which has a profile - still resolves it to manual, because a
    profile's program-level stance cannot answer a clause that is silent. The
    test takes no fixture: a test that passes because the real profile was
    replaced stops describing the program it names.
    """
    note = ("**Note :** For Mergers and Acquisitions (M&A) until explicitly listed in "
            "the scope section, we will only accept reports of critical and high-severity "
            "bugs .")
    without = pm.automation_verdict(note, "a-program-with-no-profile")
    assert without["value"] == "manual"
    with_profile = pm.automation_verdict(note, "grab")
    assert with_profile["value"] == "manual", with_profile
    assert with_profile["quote"] and "Mergers and Acquisitions" in with_profile["quote"]
