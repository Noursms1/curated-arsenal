# -*- coding: utf-8 -*-
"""A push to main must not be able to take another commit's verdict away.

On 2026-12-23 the validation merge landed on main as `fb25357` and its CI run was
cancelled sixteen seconds later with no jobs and no failure: an older run on main was
still going, `fb25357` was waiting behind it, and the next push cancelled the waiting
run and took its place. GitHub keeps at most one pending run per concurrency group, so
queueing alone cannot protect a verdict.

Two things have to hold, and the file has to show both to a reader: the default branch
never cancels in progress, and its group is per commit so nothing is ever pending
behind anything. A constant in either place is the failure this test exists to catch.
"""
from __future__ import annotations

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CI = os.path.join(ROOT, ".github", "workflows", "ci.yml")


def _concurrency() -> dict:
    """The `concurrency:` block, as the two settings it carries."""
    text = open(CI, encoding="utf-8").read()
    block = re.search(r"^concurrency:\n(?P<body>(?:[ \t]+.*\n|\n)+)", text, re.MULTILINE)
    assert block is not None, "ci.yml has no concurrency block"
    body = block.group("body")
    found = {}
    for name in ("group", "cancel-in-progress"):
        match = re.search(r"^[ \t]+%s:[ \t]*(?P<value>.+?)[ \t]*$" % re.escape(name),
                          body, re.MULTILINE)
        assert match is not None, "the concurrency block has no %s" % name
        found[name] = match.group("value")
    return found


def test_the_default_branch_never_cancels_a_run_in_progress():
    value = _concurrency()["cancel-in-progress"]
    assert value not in ("true", "false"), (
        "a constant is one behaviour for every ref; the default branch must never cancel")
    assert "refs/heads/main" in value, value
    # The condition as written: true everywhere except the default branch.
    assert value.replace(" ", "") in ("${{github.ref!='refs/heads/main'}}",
                                      "${{github.ref!=\"refs/heads/main\"}}"), value


def test_the_default_branch_gets_one_group_per_commit():
    """One pending run per group is GitHub's rule; a shared group loses verdicts."""
    group = _concurrency()["group"]
    assert "github.ref" in group, group
    assert "github.sha" in group, (
        "without the commit in the key, a push to main cancels the run already waiting "
        "behind the one in flight - which is how fb25357's verdict was lost")
    assert "refs/heads/main" in group, (
        "the commit belongs in the key only on the default branch; a branch keeps one "
        "group per ref so the newer commit supersedes the older one")
