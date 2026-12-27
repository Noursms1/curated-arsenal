# -*- coding: utf-8 -*-
"""The admin page as a surface: every route it owns has a control, and no action is silent.

Two defects are what this file is against.

The first is a route the API answers and the page cannot reach. The count in the review
that opened this work was nine; it was wrong, and the correction is recorded here rather
than quietly applied. ``app.py`` carried twenty-five ``/api/admin/*`` routes and the page
had a control for sixteen of them, so eleven were unreachable from the page, not nine. The
review's own list named eleven line numbers and called the list nine.

The two the number missed are two of the three ``DELETE`` routes -
``/api/admin/requests/<id>`` and ``/api/admin/callers/<id>``; the pilot delete was wired.
They are missed by exactly the reading that produced nine: a path-only check. Both paths
are prefixes of routes the page did use (``/requests/<id>/approve``,
``/callers/<id>/plan``), so a search for the path finds the other route's control and
counts it. The guard below matches method and path, and requires
the route's own ending, so a path that is a prefix of another cannot stand in for it. It is
the same miscount this file made in its first version, found by running it against the old
page and getting nine.

A route added without a control now fails here.

The second is a click that changes nothing: an action whose failure is printed at the top
of a long page, and a confirmation the browser may suppress - which returns false and
leaves the click doing nothing at all. Every action carries its own state on its row, and
no action asks the browser to confirm.
"""
from __future__ import annotations

import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "static", "js", "admin.js")
APP = os.path.join(ROOT, "app.py")


def _script() -> str:
    return open(SCRIPT, encoding="utf-8").read()


def _routes() -> list:
    """Every admin route as (method, path). The method is half of the route.

    A path alone is not an identity here: ``DELETE /api/admin/requests/<id>`` and
    ``POST /api/admin/requests/<id>/approve`` share a prefix, so a path-only reading finds
    a control for the delete that belongs to the approve.
    """
    text = open(APP, encoding="utf-8").read()
    found = []
    for match in re.finditer(
            r'@app\.route\("(/api/admin[^"]*)"(?:,\s*methods=\["([A-Z]+)"\])?', text):
        found.append((match.group(2) or "GET", match.group(1)))
    return found


def _pattern(route: str) -> str:
    """A route as a search pattern: a path parameter is anything the page builds.

    The page reaches a parameterised route by concatenation - '/api/admin/callers/' +
    encodeURIComponent(id) + '/limits' - so the parameter has to match across the
    concatenation rather than inside one quoted string. The pattern ends where the route
    ends: a route that ends in a literal must not match a longer path that continues past
    it, which is how '/limits' would otherwise be satisfied by '/limits/clear'.
    """
    parts = re.split(r"<[^>]+>", route)
    pattern = ".*?".join(re.escape(part) for part in parts)
    if not route.endswith(">") and route.endswith(tuple("abcdefghijklmnopqrstuvwxyz")):
        pattern += r"(?![\w/<-])"
    return pattern


def _reachable(route: tuple, script: str) -> bool:
    """Whether the page makes this call: the path, and for anything but GET, the method.

    A path that is a prefix of another route's path is not enough on its own, so the
    method has to appear where the page would write it: in the options of the same call.
    """
    method, path = route
    for match in re.finditer(_pattern(path), script, re.S):
        if method == "GET":
            return True
        window = script[match.end():match.end() + 200]
        if re.search(r"method:\s*'%s'" % method, window):
            return True
    return False


def test_the_route_list_is_not_empty():
    """A guard that passes because it read nothing is not a guard."""
    routes = _routes()
    assert len(routes) >= 20, routes
    assert len({path for _, path in routes}) == len(routes), "two routes share a path"


def test_every_admin_route_has_a_control_on_the_page():
    script = _script()
    missing = ["%s %s" % route for route in _routes() if not _reachable(route, script)]
    assert not missing, (
        "These admin routes have no control in static/js/admin.js, so the operator cannot "
        "do from the page what the API would do for him: %s" % ", ".join(missing)
    )


def test_the_guard_counts_the_routes_it_says_it_counts():
    """Thirty-six routes: twenty-nine before the email announcements, three for that feature
    (read the destination, save it, retry one request's email) and four for invitations (list,
    send, resend, revoke). Every one is on the page: the panels save and send, and each row
    carries its own action. Paths are one per route because this guard keeps one path per
    route, which is what lets it say which control a path has."""
    routes = _routes()
    # 37 since POST /api/admin/artefacts/claim landed: the ownerless artefacts need an
    # admin who can say whose they are, and a route with no control is not a tool.
    assert len(routes) == 37, "%d admin routes" % len(routes)
    assert len([route for route in routes if route[0] == "DELETE"]) == 3


def test_no_action_asks_the_browser_to_confirm():
    """A suppressed confirm returns false, and the click then does nothing and says nothing."""
    script = _script()
    assert not re.search(r"\bconfirm\s*\(", script), "window.confirm is back in the page"
    assert "openDialog(" in script, "confirmation is drawn in the page instead"


def test_every_action_reports_on_the_row_it_belongs_to():
    """The row is where the reader is looking, so the row is where the answer goes."""
    script = _script()
    assert "function rowState(" in script
    assert "function rowBusy(" in script
    # Every action that talks to the server and can fail names its own row in the failure
    # path: the catch either sets the row's state or goes through handleError after it.
    for action in ("approveRequest", "rejectRequest", "retryAnnouncement"):
        block = script.split("function %s(" % action, 1)[1].split("\n    function ", 1)[0]
        assert "rowState(" in block, action
        assert ".catch(" in block, action


def test_the_listener_survives_a_redrawn_row():
    """Rows are drawn after every refresh; a listener bound per row dies with the row."""
    script = _script()
    assert "data-action" in script
    assert re.search(r"document\.addEventListener\('click'", script), (
        "the action listener must live on a node that is never replaced"
    )


def test_the_page_opens_on_what_needs_a_decision(client):
    page = client.get("/admin").get_data(as_text=True)
    attention = page.index('id="attention"')
    requests = page.index('id="requestsSection"')
    callers = page.index('id="callersSection"')
    activity = page.index('id="activitySection"')
    assert attention < requests < callers < activity
    # and the block collapses to one line when every count is zero
    assert 'id="decisionQuiet"' in page
    assert 'id="decisionHot"' in page


def test_the_requests_table_opens_on_the_undecided_rows(client):
    page = client.get("/admin").get_data(as_text=True)
    script = _script()
    assert 'id="reqWaiting"' in page and 'id="reqDecided"' in page
    assert "reqMode: 'waiting'" in script


def test_callers_have_one_menu_search_sort_and_pages(client):
    page = client.get("/admin").get_data(as_text=True)
    script = _script()
    assert 'id="callerSearch"' in page
    assert 'id="callerSort"' in page
    assert 'id="callerPager"' in page
    assert "function callerMenu(" in script
    assert "function showMenu(" in script


def test_the_footer_names_the_commit_the_deployment_and_the_way_back(client):
    page = client.get("/admin").get_data(as_text=True)
    assert 'id="buildCommit"' in page
    assert "Back to the site" in page
    assert 'href="/"' in page


def test_the_admin_gate_is_unchanged(client, admin_secret):
    """This work is a page and its wiring: the surface still authenticates one way."""
    page = client.get("/admin").get_data(as_text=True)
    assert admin_secret not in page
    assert "sessionStorage" in page
    assert "X-Arsenal-Admin" in page
    assert client.get("/api/admin/requests").status_code == 401
    refused = client.get("/api/admin/requests",
                         headers={"X-Arsenal-Admin": "x" * len(admin_secret)})
    assert refused.status_code == 401
    assert client.get("/api/admin/requests",
                      headers={"X-Arsenal-Admin": admin_secret}).status_code == 200


def test_the_summary_line_never_claims_a_store_it_was_not_told(client):
    """Row 37 of the merge inventory: the page said "state store: unknown" for a month.

    The health change stopped reporting the store from /api/admin/session, and the page kept
    printing `session.access.state_store || 'unknown'`, so it claimed not to know where its
    state lived while the store was a perfectly known file. The page prints counts only now,
    and this test fails if the claim comes back - the failure a merge would otherwise lose
    silently, because nothing breaks when a page starts lying.
    """
    script = _script()
    assert "state_store" not in script, (
        "the page reads a field /api/admin/session no longer carries, so it would print "
        "'unknown' again"
    )
    block = script.split("summaryLine.textContent", 1)[1].split(";", 1)[0]
    assert "unknown" not in block, block
    assert "callers" in block, block


def test_the_session_answer_carries_no_state_store(client, admin_secret):
    """Why the page cannot print it: the answer does not contain it."""
    payload = client.get("/api/admin/session",
                         headers={"X-Arsenal-Admin": admin_secret}).get_json()
    assert "state_store" not in json.dumps(payload["result"]["access"])
