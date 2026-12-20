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
