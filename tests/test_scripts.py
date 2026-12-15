# -*- coding: utf-8 -*-
"""Static integrity of every tool script, and the dependency audit."""
from __future__ import annotations

import ast
import glob
import os

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = sorted(glob.glob(os.path.join(BASE_DIR, "data", "scripts", "*.py")))

EXECUTABLE_NODES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Assign,
    ast.AnnAssign,
    ast.Import,
    ast.ImportFrom,
    ast.If,
    ast.For,
    ast.While,
    ast.With,
    ast.Try,
)


def test_scripts_exist():
    assert len(SCRIPTS) > 100


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: os.path.basename(p))
def test_script_parses(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        source = handle.read()
    ast.parse(source)


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: os.path.basename(p))
def test_script_has_executable_code(path):
    """A file that is one big string literal runs and does nothing.

    Two tools shipped wrapped in a stray ''' pair, so Python parsed the whole
    file as a docstring: exit code 0, no output, silently useless.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        tree = ast.parse(handle.read())
    assert any(isinstance(node, EXECUTABLE_NODES) for node in tree.body), (
        "%s has no executable top-level code" % os.path.basename(path)
    )


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: os.path.basename(p))
def test_script_is_not_a_single_escaped_line(path):
    """Seven tools shipped as one line with literal \\n escapes.

    Everything after the shebang was a comment, so the tool did nothing.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        source = handle.read()
    assert source.count("\n") > 1, "%s is a single line" % os.path.basename(path)
    assert '\\n"""' not in source, "%s contains escaped newlines" % os.path.basename(path)


def test_import_audit_is_clean():
    import sys

    sys.path.insert(0, os.path.join(BASE_DIR, "scripts"))
    import audit_imports

    report = audit_imports.audit()
    assert report["problems"] == []
    assert report["missing"] == []
    assert report["runtime_gaps"] == []


def test_requirements_covers_every_third_party_import():
    import sys

    sys.path.insert(0, os.path.join(BASE_DIR, "scripts"))
    import audit_imports

    report = audit_imports.audit()
    declared = set(report["declared"])
    for module in report["third_party_modules"]:
        distributions = audit_imports.MODULE_TO_DISTRIBUTION[module]
        for distribution in distributions:
            assert distribution.lower() in declared, "%s missing for %s" % (distribution, module)


def test_requirements_pins_have_upper_bounds():
    """A dependency without an upper bound is how a deploy breaks on its own."""
    for name in ("requirements.txt", "requirements-dev.txt"):
        path = os.path.join(BASE_DIR, name)
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                entry = line.split("#", 1)[0].strip()
                if not entry or entry.startswith("-"):
                    continue
                assert "<" in entry, "%s has no upper bound: %s" % (name, entry)
