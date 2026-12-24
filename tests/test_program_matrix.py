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
    # A policy that never mentions automation is permitted: the owner's rule, text read and
    # no prohibition in it. What is not permitted is a policy that mentions automation and was
    # not resolved into a ban, which is the case that keeps the answer from being a default.
    silent = pm.automation_verdict("We like reports about our products.", "x")
    assert silent["state"] == "says_nothing"
    unstated = pm.automation_verdict(
        "Automated tools are used by our own security team.", "x")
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


# --------------------- allowed needs a stated permission, not the absence of a ban
def test_a_policy_that_names_automation_and_permits_nothing_is_not_allowed():
    """The defect this closes: "we found no prohibition" read as "the program says yes".

    legalrobot's only automation sentence is an exclusion list item. Nothing in it says a
    scanner may run, and version 1 of the reader called that allowed.
    """
    legalrobot = ("* Anything from an automated scan, anything that is already public, or "
                  "anything not under our control (Intercom chat box, Disqus blog comments).")
    verdict = pm.automation_verdict(legalrobot, "a-program-with-no-profile")
    assert verdict["value"] != "allowed", verdict
    assert verdict["value"] == "unstated", verdict

    # A sentence that states a rule, names automation and grants nothing: the reader has
    # something to read and still no permission in it.
    nothing_granted = pm.automation_verdict(
        "Automated tools are used by our own security team.", "a-program-with-no-profile")
    assert nothing_granted["value"] == "unstated", nothing_granted
    assert "did not read as a prohibition" in (nothing_granted["reason"] or "")

    permitted = pm.automation_verdict(
        "* Note: We _do_ allow the use of automated tools so long as they do not produce "
        "excessive amounts of traffic.", "a-program-with-no-profile")
    assert permitted["value"] == "allowed", permitted
    assert "allow" in (permitted["quote"] or "").lower()


def test_a_permission_that_excludes_the_automated_case_is_not_a_permission():
    """bookingcom: "you can use a real account (except for automated testing)"."""
    bookingcom = ("If you cannot reproduce an issue with a test account, you can use a real "
                  "account (except for automated testing).")
    verdict = pm.automation_verdict(bookingcom, "a-program-with-no-profile")
    # Two readings reach the same answer here and both are refusals: the sentence is not a
    # permission (no_permission_stated), or it is the only automation rule and it permits
    # the non-automated case (non_automated_only). What it must never be is `allowed`.
    assert verdict["value"] in ("unstated", "restricted"), verdict
    assert verdict["value"] != "allowed"


def test_politeness_does_not_turn_a_negative_imperative_into_a_request():
    """blockchain: "Please do NOT use automatic scanners" is a ban, not a request."""
    verdict = pm.automation_verdict(
        "- Please do NOT use automatic scanners. We cannot accept any submissions found by "
        "using automatic scanners.", "a-program-with-no-profile")
    assert verdict["value"] == "restricted", verdict
    assert "automatic scanners" in (verdict["quote"] or "").lower()


def test_a_ban_on_security_scanners_is_a_ban_and_does_not_absorb_the_next_bullet():
    """mapbox: "**Do not** use security scanners", with the emphasis markers in the text."""
    policy = ("## Rules\n"
              "- **Do not** subject our website to DoS, DDoS, scraping or automated attack.\n"
              "- **Do not** use security scanners or tools which may cause DoS against our "
              "web services.\n"
              "- **Do not** try to gain access to another user's account or data - please use "
              "test accounts.\n")
    verdict = pm.automation_verdict(policy, "a-program-with-no-profile")
    assert verdict["value"] == "restricted", verdict
    assert "please use test accounts" not in (verdict["quote"] or "")


def test_refrain_from_automated_scanning_is_a_rule():
    """goodrx: "Refrain from automated scanning against these URLs" - verb first, no modal."""
    verdict = pm.automation_verdict(
        "* Refrain from automated scanning against these URLs: https://www.example.com/a",
        "a-program-with-no-profile")
    assert verdict["value"] == "restricted", verdict


def test_a_report_list_under_a_refrain_lead_in_is_not_a_method_ban():
    """homebargains: "we'd like to ask you to refrain from: ... Forwarding the output of
    vulnerability scanners". The list forbids forwarding output, not running a scanner.

    This is the regression the goodrx fix caused when "refrain" was made a rule marker
    everywhere: the lead-in became a prohibition and the item inherited it.
    """
    policy = ("# Exclusions\n"
              "While researching, we'd like to ask you to refrain from:\n"
              "* Denial of service\n"
              "* Spamming\n"
              "* Forwarding the output of vulnerability scanners such as Nessus\n")
    verdict = pm.automation_verdict(policy, "a-program-with-no-profile")
    assert verdict["value"] == "unstated", verdict


# --------------------- five states, each a different true statement
def test_the_five_states_are_five_different_statements():
    forbids = pm.automation_verdict("Do not use automated scanners against this program.", "x")
    assert forbids["state"] == pm.STATE_FORBIDS
    limits = pm.automation_verdict(
        "Please limit any automated scanning to 60 requests per second.", "x")
    assert limits["state"] == pm.STATE_LIMITS, limits
    assert "60 requests per second" in (limits["quote"] or "")
    permits = pm.automation_verdict(
        "Feel free to use security scanners, but please don't copy-paste their output.", "x")
    assert permits["state"] == pm.STATE_PERMITS, permits
    nothing = pm.automation_verdict(
        "We like reports about our products. Test accounts are available.", "x")
    assert nothing["state"] == pm.STATE_SAYS_NOTHING
    unresolved = pm.automation_verdict(
        "Automated tools are used by our own security team.", "x")
    assert unresolved["state"] == pm.STATE_COULD_NOT_TELL
    assert len({forbids["state"], limits["state"], permits["state"], nothing["state"],
                unresolved["state"]}) == 5


def test_a_rate_cap_is_a_condition_and_the_gate_still_asks():
    """`limits` is not a pass. The step runs only after the person has seen the cap.

    files' policy: "Limit automated testing to a combined maximum of two requests per second
    across all in-scope assets." The state says what was found; the gate says the run is not
    settled by it, which is the difference between "you may run at two requests per second" and
    "you may run".
    """
    from engine import program_rules, step_policy

    cap = ("Limit automated testing to a combined maximum of two requests per second across all "
           "in-scope assets.")
    verdict = pm.automation_verdict(cap, "a-program-with-no-profile")
    assert verdict["state"] == pm.STATE_LIMITS, verdict
    assert "two requests per second" in (verdict["quote"] or "")
    gate = program_rules.check(cap, None, program_rules.CLASS_AUTOMATED)
    assert gate["status"] != "allowed", gate
    assert gate["automation_reading"]["state"] == pm.STATE_LIMITS
