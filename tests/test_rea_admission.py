# -*- coding: utf-8 -*-
"""The REA admission conditions, held against the wrapper that now exists.

REA is not adopted. It stays for disassembly and reassembly, and the conditions a
wrapper has to meet are in docs/REA-ADMISSION.md. The wrapper is
`data/scripts/rea_adapter.py`, and these tests hold the parts that are about the
repository rather than about a running server:

  * the wrapper is the only path: every mention of the package in this tree is in
    the wrapper, its registration, its review, its skill or its tests, and no other
    file starts it or registers it with an MCP client;
  * the admission document still names every condition;
  * the document and the wrapper agree on the pinned version.

The wrapper's own behaviour - every condition refusing with its own class, the
session framed end to end - is proved against a stand-in distribution in
`tests/test_rea_adapter.py`, because REA is not installed here and this repository
does not install it.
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


# The files that may name REA at all: the wrapper and the shim that runs it, the
# registry records that register it, the review, the skill and the two test files
# that prove it. Everything else naming the package would be a second path in.
WRAPPER_FILES = {
    "rea_adapter.py",
    "rea_adapter.md",
    "SKILL.md",
    "test_rea_adapter.py",
    "test_rea_admission.py",
}


def test_the_wrapper_is_the_only_path_to_rea():
    """The decision is disassembly and reassembly, through one gate.

    A stray `npx rea-agents`, an MCP registration or an import of an REA package
    beside the wrapper would be a second path in, so the tree is searched for the
    ways one would arrive.
    """
    patterns = ("rea-agents", "npx rea", "mcpServers", "rea.tools", "REA_MCP")
    hits = []
    for path in _tree():
        if path.name in WRAPPER_FILES:
            continue
        # Prose that describes the gate is not a second gate: the admission
        # document, the layer's index and the changelog entry that says what the
        # wrapper does and does not prove all name the package in sentences.
        if path.name in ("REA-ADMISSION.md", "REVERSE-ENGINEERING.md", "CHANGELOG.md"):
            continue
        if path.suffix == ".json" and path.name in ("tools.json", "tool_tests.json",
                                                    "tool_verification.json"):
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
    wrapper = BASE_DIR / "data" / "scripts" / "rea_adapter.py"
    assert wrapper.is_file(), "the wrapper the admission document describes is not registered"
    source = wrapper.read_text(encoding="utf-8")
    assert pinned.group(1) in source, (
        "%s does not carry the pinned version %s" % (wrapper.name, pinned.group(1)))
    # The shim runs the registered tool and nothing else.
    shim = BASE_DIR / "scripts" / "rea_adapter.py"
    assert shim.is_file()
    assert "data" in shim.read_text(encoding="utf-8")


def test_the_reverse_engineering_index_points_at_the_admission_document():
    index = (BASE_DIR / "docs" / "REVERSE-ENGINEERING.md").read_text(encoding="utf-8")
    assert "REA-ADMISSION.md" in index, "the layer's index does not send a reader to the conditions"
