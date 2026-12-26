# -*- coding: utf-8 -*-
"""Every admin route has a control on the page, or is declared as not having one.

The review found eleven admin endpoints with no control in `static/js/admin.js`: a route
nobody can reach from the page is a promise rather than a tool. This test reads the routes
from `app.py` and the calls from the script, and fails when a route is added without a
control - the declared list below is the debt that already existed, kept visible rather
than left to be rediscovered.
"""
from __future__ import annotations

import ast
import os
import re

from conftest import BASE_DIR

# Routes the review found unreachable, named with what each would need. A route leaves
# this list when a control lands, not when someone decides it is fine.
DECLARED_UNWIRED = {
    "/api/admin/callers/<caller_id>/limits",        # per-caller limits
    "/api/admin/callers/<caller_id>/limits/clear",  # clear them
    "/api/admin/deletions",                         # the access layer's deletion log
    "/api/admin/events",                            # the access events
    "/api/admin/history",                           # every caller's runs
    "/api/admin/history/claim",                     # claim unowned runs
    "/api/admin/history/run/<run_id>",              # one run
    "/api/admin/limits/migrate",                    # migrate limits between plans
    "/api/admin/usage",                             # what each key spent
}


def admin_routes():
    with open(os.path.join(BASE_DIR, "app.py"), encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    routes = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            name = getattr(decorator.func, "attr", None)
            if name != "route" or not decorator.args:
                continue
            path = getattr(decorator.args[0], "value", "")
            if isinstance(path, str) and path.startswith("/api/admin"):
                routes.append(path)
    return sorted(set(routes))


def script():
    with open(os.path.join(BASE_DIR, "static", "js", "admin.js"), encoding="utf-8") as handle:
        return handle.read()


def wired(path, body):
    """Whether the script calls this route.

    The script builds paths by concatenation - `'/api/admin/callers/' + id + '/plan'` -
    so a search for the whole path would miss every route with a parameter in it. Every
    literal fragment of the path has to appear in the script, which is what concatenation
    leaves behind.
    """
    fragments = [part for part in re.split(r"<[a-z_]+>", path) if len(part) >= 4]
    return bool(fragments) and all(fragment in body for fragment in fragments)


def test_every_admin_route_is_wired_or_declared():
    body = script()
    missing = [path for path in admin_routes()
               if not wired(path, body) and path not in DECLARED_UNWIRED]
    assert not missing, (
        "admin routes with no control on the page and no declaration: %s" % ", ".join(missing))


def test_the_declared_debt_is_still_debt():
    """A declared route that gains a control leaves the list, rather than lingering."""
    body = script()
    fixed = [path for path in DECLARED_UNWIRED if wired(path, body)]
    assert not fixed, "these routes now have controls; take them out of the debt list: %s" % fixed


def test_the_operation_set_controls_are_wired():
    body = script()
    for path in ("/api/admin/ops", "/api/admin/ops/assign", "/api/admin/ops/set"):
        assert wired(path, body), path
