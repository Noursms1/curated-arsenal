"""Four controls for the policy-rule check, plus the two that stop it lying.

The check reads the place this codebase keeps its decisions - the policy files - not
the controllers, which only ask the question.
"""

import os
import textwrap

from engine import policy_review as pr


def write(tmp_path, name, body):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body))
    return str(p)


POLICY = """
    class IssuePolicy < BasePolicy
      %s
    end
"""


def test_control_1_subject_property_alone_fires(tmp_path):
    path = write(tmp_path, "app/policies/issue_policy.rb",
                 POLICY % "rule { ~subject.confidential }.enable :read_issue")
    leads = pr.scan_file(path)
    assert len(leads) == 1
    assert leads[0]["ability"] == "read_issue"
    assert leads[0]["state"] == "lead"


def test_control_2_parent_ability_is_silent(tmp_path):
    path = write(tmp_path, "app/policies/issue_policy.rb",
                 POLICY % "rule { can?(:read_project) & ~subject.confidential }.enable :read_issue")
    assert pr.scan_file(path) == []


def test_control_3_membership_condition_is_silent(tmp_path):
    path = write(tmp_path, "app/policies/issue_policy.rb",
                 POLICY % "rule { developer_access & subject.visible? }.enable :read_issue")
    assert pr.scan_file(path) == []


def test_control_4_public_predicate_alone_fires(tmp_path):
    path = write(tmp_path, "app/policies/snippet_policy.rb",
                 POLICY % "rule { subject.public? }.enable :read_snippet")
    leads = pr.scan_file(path)
    assert len(leads) == 1 and leads[0]["ability"] == "read_snippet"


def test_write_abilities_are_out_of_scope(tmp_path):
    """This pattern is about reads. A write ability enabled loosely is a different
    question with a different exploit, and mixing them would make the count mean
    nothing."""
    path = write(tmp_path, "app/policies/issue_policy.rb",
                 POLICY % "rule { ~subject.confidential }.enable :update_issue")
    assert pr.scan_file(path) == []


def test_the_module_makes_no_network_requests(tmp_path):
    assert pr.REQUESTS == 0
    src = open(os.path.join(os.path.dirname(pr.__file__), "policy_review.py")).read()
    for banned in ("urllib", "import requests", "requests.get(", "http.client", "socket"):
        assert banned not in src, banned
    out = pr.scan(str(tmp_path))
    assert out["requests"] == 0 and out["leads"] == []
