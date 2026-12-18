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


def test_every_inline_handler_is_defined():
    texts = _sources()
    missing = []
    for path in TEMPLATES:
        text = texts.get(path, "")
        for name in sorted(set(HANDLER.findall(text))):
            if not _defined(name, texts):
                missing.append((path, name))
    assert not missing, "a page names a handler nothing defines: %s" % (missing,)


def test_the_history_button_is_wired_to_something():
    page = open("templates/index.html", encoding="utf-8").read()
    assert 'onclick="loadHistory()"' in page
    assert _defined("loadHistory", _sources()), "the history button has no handler"
