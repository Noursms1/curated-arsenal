# -*- coding: utf-8 -*-
"""The words the owner reads in /admin, held to the meaning of the thing they name."""
from __future__ import annotations

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "static", "js", "admin.js")


def test_no_bare_status_code_reaches_the_owner():
    """`Request failed (410)` sent a reader to a preview URL looking for a broken secret."""
    text = open(SCRIPT, encoding="utf-8").read()
    assert "Request failed (" not in text
    assert "statusSentence(" in text


def test_each_status_that_changed_a_plan_has_a_sentence():
    text = open(SCRIPT, encoding="utf-8").read()
    block = text.split("var STATUS_SENTENCES = {", 1)[1].split("};", 1)[0]
    for status in ("401", "404", "410", "429", "503"):
        assert re.search(r"\b%s:" % status, block), status
    assert "deployment is gone" in block, "410 must say the deployment is gone"
    assert "not in this deployment" in block, "404 must say the route is not deployed"
    assert "admin secret was refused" in block, "401 must name the secret"
    assert "5" in block and "server failed" in text, "a 5xx falls back to a sentence too"


def test_suspend_is_called_revoke_where_the_owner_acts():
    """A person who reads Suspend believes it is temporary. It refuses the key for good."""
    text = open(SCRIPT, encoding="utf-8").read()
    assert "'Suspend'" not in text
    assert "'Revoke'" in text
    # and a suspended caller reads as revoked in the table
    assert "caller.status === 'suspended' ? 'revoked'" in text
