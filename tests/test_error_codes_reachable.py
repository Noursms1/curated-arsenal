# -*- coding: utf-8 -*-
"""Every refusal code is reachable from a test, or is named here as not reachable.

A code in the enum that nothing produces is a promise, not a protection: the caller is
told it can happen, and no door leads to it. This test binds the enum to the tests that
name each code, and keeps the ones with no test visible rather than letting the enum grow
faster than the doors.

It is a binding, not a proof of behaviour: a test that names a code is evidence the door
exists, and the door's own behaviour is that test's job. What it stops is a new code
arriving with nothing behind it.
"""
from __future__ import annotations

import os
import re

from conftest import BASE_DIR

from engine import contract

# Codes the tests do not yet reach. Each one is debt with the door it needs; the list may
# only shrink. A code that gains a test leaves it, and this test fails if one lingers.
DECLARED_UNREACHED = {
    # Each of these needs the door named beside it. They are the enum's debt, and the list
    # may only shrink: a code that gains a test has to leave it.
    "invalid_target": "the scope gate refuses as scope_denied; nothing produces this one",
    "approval_not_stored": "an approval whose write fails: needs a store that refuses",
    "tool_timeout": "a tool that runs past its timeout, through the route",
    "internal_error": "the route's last-resort handler",
    "artefact_missing": "an artefact fetch for an id that is not stored",
    "proof_malformed": "a proof document that does not parse",
    "verifier_timed_out": "a verifier that runs past its clock",
    "package_unreadable": "an upload whose bytes cannot be read",
    "empty_package": "an upload of zero bytes",
}


def test_every_error_code_is_named_by_a_test():
    tests_dir = os.path.join(BASE_DIR, "tests")
    body = []
    for name in sorted(os.listdir(tests_dir)):
        if not name.endswith(".py") or name == os.path.basename(__file__):
            continue
        with open(os.path.join(tests_dir, name), encoding="utf-8") as handle:
            body.append(handle.read())
    blob = "\n".join(body)
    missing = [code for code in contract.ERROR_CODES
               if not re.search(r"[\"']%s[\"']" % re.escape(code), blob)
               and code not in DECLARED_UNREACHED]
    assert not missing, (
        "error codes no test names: %s. Bind each to a test that hits it through the real "
        "door, or declare it as debt here with the door it needs." % ", ".join(missing))


def test_the_declared_debt_is_still_debt():
    tests_dir = os.path.join(BASE_DIR, "tests")
    blob = []
    for name in sorted(os.listdir(tests_dir)):
        if name.endswith(".py") and name != os.path.basename(__file__):
            with open(os.path.join(tests_dir, name), encoding="utf-8") as handle:
                blob.append(handle.read())
    joined = "\n".join(blob)
    fixed = [code for code in DECLARED_UNREACHED
             if re.search(r"[\"']%s[\"']" % re.escape(code), joined)]
    assert not fixed, "these codes now have tests; take them out of the debt list: %s" % fixed
