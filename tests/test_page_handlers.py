# -*- coding: utf-8 -*-
"""Every handler a page names must exist in the JavaScript that page loads.

A button with onclick="loadHistory()" sat on the deployed page while the
function existed nowhere: the button did nothing, and a screenshot taken by
calling the renderer directly could not show it. This test reads the inline
handlers out of the templates and looks for the definition in the templates or
in the shared client, so a missing one fails here instead of in his browser.
"""
from __future__ import annotations

import os
import re

TEMPLATES = ("templates/index.html", "templates/tool_detail.html",
             "templates/request_access.html", "templates/admin.html")

HANDLER = re.compile(r'on(?:click|change|submit|input)="\s*([A-Za-z_$][\w$]*)\s*\(')


def _sources():
    texts = {}
    for path in TEMPLATES:
        if os.path.exists(path):
            texts[path] = open(path, encoding="utf-8").read()
    for name in sorted(os.listdir("static/js")):
        if name.endswith(".js"):
            path = os.path.join("static/js", name)
            texts[path] = open(path, encoding="utf-8").read()
    return texts


def _defined(name, texts):
    pattern = re.compile(r"function\s+%s\s*\(" % re.escape(name))
    assigned = re.compile(r"(?:window\.)?%s\s*=\s*(?:async\s*)?function" % re.escape(name))
    for text in texts.values():
        if pattern.search(text) or assigned.search(text):
            return True
    return False


def test_the_run_button_is_re_enabled_on_every_way_out_of_a_run():
    """A refusal returns from inside the try, so a re-enable after the try never ran.

    After a refused run the RUN button stayed disabled with no message and did not
    come back when both fields were retyped; only a page reload brought it back.
    Every way out of runTool - a result, a refusal, a thrown error - passes through
    the finally, and nothing else may touch the button's disabled state.
    """
    page = open("templates/tool_detail.html", encoding="utf-8").read()
    start = page.index("async function runTool()")
    body = page[start:page.index("\n        }", start)]
    assert body.count("btn.disabled = false") == 1
    finally_at = body.find("finally")
    assert finally_at != -1, "the button's re-enable is not in a finally"
    assert body.index("btn.disabled = false") > finally_at


def test_every_inline_handler_is_defined():
    texts = _sources()
    missing = []
    for path in TEMPLATES:
        text = texts.get(path, "")
        for name in sorted(set(HANDLER.findall(text))):
            if not _defined(name, texts):
                missing.append((path, name))
    assert not missing, "a page names a handler nothing defines: %s" % (missing,)


def test_the_history_button_went_with_the_console_and_left_nothing_dangling():
    """The button was on the door's console. The door carries no console now, and the
    function it called is still defined, so no page calls a name nothing defines."""
    page = open("templates/index.html", encoding="utf-8").read()
    assert 'onclick="loadHistory()"' not in page
    # It was defined inline in the door's page, so nothing defines it any more: no surface may
    # still call it.
    for name, text in _sources().items():
        assert "loadHistory" not in text, name


def test_every_arsenal_function_a_page_calls_is_exported():
    """The same class as the dead button: a name the page calls that nothing defines."""
    texts = _sources()
    client = open("static/js/arsenal-client.js", encoding="utf-8").read()
    exported = set(re.findall(r"window\.arsenal\.([A-Za-z_$][\w$]*)\s*=", client))
    exported |= set(re.findall(r"^\s{8}([A-Za-z_$][\w$]*):", client, re.M))
    called = set()
    for path in TEMPLATES:
        text = texts.get(path, "")
        called |= set(re.findall(r"arsenal\.([A-Za-z_$][\w$]*)\s*\(", text))
    missing = sorted(name for name in called if name not in exported)
    assert not missing, "a page calls arsenal.%s, which the client does not export" % missing
