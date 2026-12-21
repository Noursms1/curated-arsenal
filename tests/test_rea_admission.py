# -*- coding: utf-8 -*-
"""The REA admission conditions, checked while nothing is installed.

REA is not adopted. It stays for disassembly and reassembly, and the conditions a
wrapper would have to meet are in docs/REA-ADMISSION.md. These tests hold the parts
that can be checked today: that nothing in this repository reaches REA by any path
other than a wrapper that does not exist yet, that the admission document still
names every condition, and that the document and the code would have to agree on
the version.

When the wrapper is written, the tests that say "nothing invokes REA" become the
tests that say "the wrapper refuses these four configurations", and this file is
where that change happens.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
DOC = BASE_DIR / "docs" / "REA-ADMISSION.md"

CONDITIONS = (
    "The version is pinned",
    "The provider is Ghidra only",
    "The process, device, browser and native-UI tools are disabled",
    "No HTTP transport",
    "No installation at run time",
    "Every call carries the run's identity",
    "The output is a claim until compared",
)


def _tree():
    """Every file a run could reach, without the vendored and generated ones."""
    skip = {".git", "node_modules", "__pycache__", "cases", "docs"}
    for root, folders, files in os.walk(BASE_DIR):
        folders[:] = [name for name in folders if name not in skip]
        for name in files:
            if name.endswith((".py", ".js", ".json", ".md")):
                yield Path(root) / name


def test_nothing_invokes_rea_yet():
    """The decision is disassembly and reassembly, and no wrapper exists.

    A stray `npx rea-agents`, an MCP registration or an import of an REA package
    would be an adoption nobody decided, so the tree is searched for the ways one
    would arrive.
    """
    patterns = ("rea-agents", "npx rea", "mcpServers", "rea.tools", "REA_MCP")
    hits = []
    for path in _tree():
        if path.name in ("test_rea_admission.py", "REA-ADMISSION.md", "REVERSE-ENGINEERING.md"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for pattern in patterns:
            if pattern in text:
                hits.append("%s: %s" % (path.relative_to(BASE_DIR), pattern))
    assert hits == [], "something reaches REA without a wrapper: %s" % hits


def test_the_admission_document_names_every_condition():
    text = DOC.read_text(encoding="utf-8")
    for condition in CONDITIONS:
        assert condition in text, "the admission document no longer states: %s" % condition


def test_the_document_and_any_wrapper_would_have_to_agree_on_the_version():
    """The pin is the contract. Today the only place it lives is the document."""
    text = DOC.read_text(encoding="utf-8")
    pinned = re.search(r"rea-agents-(\d+\.\d+\.\d+)", text)
    assert pinned, "the admission document no longer pins a version"
    wrappers = [path for path in _tree() if "rea_adapter" in path.name]
    for wrapper in wrappers:
        source = wrapper.read_text(encoding="utf-8", errors="replace")
        assert pinned.group(1) in source, (
            "%s does not carry the pinned version %s" % (wrapper.name, pinned.group(1)))


def test_the_reverse_engineering_index_points_at_the_admission_document():
    index = (BASE_DIR / "docs" / "REVERSE-ENGINEERING.md").read_text(encoding="utf-8")
    assert "REA-ADMISSION.md" in index, "the layer's index does not send a reader to the conditions"
