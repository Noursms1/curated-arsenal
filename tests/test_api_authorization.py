"""Four controls for the API authorization pattern, plus the sensitivity check.

The marker has been blind twice today - once to `params.permit(:id)[:id]`, once to
`can_read_target` - so the sensitivity control is not optional: it asserts the marker
fires on the two idioms this codebase actually writes.
"""

import textwrap

from engine import api_authorization as aa


def write(tmp_path, name, body):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body))
    return str(p)


RESOLVER = """
    module Resolvers
      class IssueResolver < BaseResolver
        %s
      end
    end
"""


def test_control_1_locate_without_authorization_fires(tmp_path):
    path = write(tmp_path, "app/graphql/resolvers/issue_resolver.rb",
                 RESOLVER % "def resolve(id:)\n  GlobalID::Locator.locate(id)\nend")
    leads = aa.scan_file(path)
    assert len(leads) == 1 and leads[0]["method"] == "resolve"


def test_control_2_authorize_before_locate_is_silent(tmp_path):
    path = write(tmp_path, "app/graphql/resolvers/issue_resolver.rb",
                 RESOLVER % "def resolve(id:)\n  issue = GlobalID::Locator.locate(id)\n  authorize! :read_issue, issue\n  issue\nend")
    assert aa.scan_file(path) == []


def test_control_3_ability_check_is_silent(tmp_path):
    path = write(tmp_path, "app/graphql/resolvers/issue_resolver.rb",
                 RESOLVER % "def resolve(id:)\n  issue = GitlabSchema.object_from_id(id, context)\n  return unless Ability.allowed?(current_user, :read_issue, issue)\n  issue\nend")
    assert aa.scan_file(path) == []


def test_control_4_object_from_id_without_check_fires(tmp_path):
    path = write(tmp_path, "app/graphql/types/query_type.rb",
                 RESOLVER % "def issue(id:)\n  GitlabSchema.object_from_id(id, context)\nend")
    leads = aa.scan_file(path)
    assert len(leads) == 1 and "object_from_id" in leads[0]["line"]


def test_sensitivity_both_real_idioms_are_seen(tmp_path):
    """Both spellings this codebase writes must be recognised as locates."""
    for body in ("GlobalID::Locator.locate(global_id)",
                 "GitlabSchema.object_from_id(global_id, context)"):
        path = write(tmp_path, "app/graphql/resolvers/x.rb",
                     RESOLVER % ("def resolve(global_id:)\n  %s\nend" % body))
        assert len(aa.scan_file(path)) == 1, body


def test_zero_requests():
    assert aa.REQUESTS == 0
    import os
    src = open(os.path.join(os.path.dirname(aa.__file__), "api_authorization.py")).read()
    for banned in ("urllib", "import requests", "http.client", "socket"):
        assert banned not in src, banned
