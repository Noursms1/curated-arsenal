"""Four controls for the nested-resource authorization check.

Two planted cases must fire and two safe idioms must stay silent. The controls come
before any real file is scanned: a check that has not been proven to fire on a
planted case, and proven to stay silent on the codebase's own safe idiom, has an
unproven silence and cannot be used to say a tree is clean.
"""

import os
import textwrap

from engine import source_review as sr


def write(tmp_path, name, body):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body))
    return str(p)


PARENT_ONLY = """
    class IssuesController < Projects::ApplicationController
      before_action :project
      before_action :authorize_read_project!

      def show
        %s
      end
    end
"""


def test_control_1_global_finder_with_only_parent_authorization_fires(tmp_path):
    path = write(tmp_path, "app/controllers/issues_controller.rb",
                 PARENT_ONLY % "@issue = Issue.find(params[:id])")
    leads = sr.scan_file(path)
    assert len(leads) == 1
    assert leads[0]["model"] == "Issue" and leads[0]["finder"] == "find"
    assert leads[0]["action"] == "show"
    assert leads[0]["state"] == "lead"
    assert leads[0]["reachable"] is None


def test_control_2_parent_association_is_silent(tmp_path):
    path = write(tmp_path, "app/controllers/issues_controller.rb",
                 PARENT_ONLY % "@issue = @project.issues.find(params[:id])")
    assert sr.scan_file(path) == []


def test_control_3_load_then_authorize_is_silent(tmp_path):
    path = write(tmp_path, "app/controllers/issues_controller.rb",
                 PARENT_ONLY % "@issue = Issue.find(params[:id])\nauthorize! :read_issue, @issue")
    assert sr.scan_file(path) == []


def test_control_4_find_by_with_explicit_id_key_fires(tmp_path):
    path = write(tmp_path, "app/controllers/merge_requests_controller.rb",
                 PARENT_ONLY % "@mr = MergeRequest.find_by(id: params[:id])")
    leads = sr.scan_file(path)
    assert len(leads) == 1 and leads[0]["finder"] == "find_by"


def test_private_methods_are_not_actions(tmp_path):
    path = write(tmp_path, "app/controllers/x_controller.rb", """
        class XController < ApplicationController
          def show
            render_ok
          end

          private

          def load_thing
            @thing = Thing.find(params[:id])
          end
        end
    """)
    assert sr.scan_file(path) == []


def test_the_module_makes_no_network_requests(tmp_path):
    assert sr.REQUESTS == 0
    src = open(os.path.join(os.path.dirname(sr.__file__), "source_review.py")).read()
    for banned in ("urllib", "requests.", "http.client", "socket"):
        assert banned not in src, banned
    out = sr.scan(str(tmp_path))
    assert out["requests"] == 0 and out["leads"] == []


def test_marker_sensitivity_real_idioms_fire(tmp_path):
    """The marker must fire on the forms this codebase writes, not just the textbook one.

    The first version knew only `params[:id]` and reported zero leads over 983
    controller files while 85 `params[:id]` occurrences sat in the same tree. A marker
    that cannot fire on the real idiom produces a silence that means nothing.
    """
    for body, model in (
        ("@topic = Projects::Topic.find(params.permit(:topic_id)[:topic_id])", "Projects::Topic"),
        ("@snippet ||= PersonalSnippet.find_by(id: permitted_params[:snippet_id])", "PersonalSnippet"),
        ("@email = Email.find(params.fetch(:id))", "Email"),
    ):
        path = write(tmp_path, "app/controllers/x_controller.rb", PARENT_ONLY % body)
        leads = sr.scan_file(path)
        assert len(leads) == 1, body
        assert leads[0]["model"] == model
