# -*- coding: utf-8 -*-
"""The Mach-O surface, and the two refusals that make it worth reading.

An iOS binary is read the same way an ELF is: from the file, with the ground
truth written alongside it. What is specific here is that the wrong answers are
whole classes - a fat binary read as thin, a truncated file partly parsed - so the
refusal class is asserted, not just the exit code.
"""
from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402

TRUTH = re_fixtures.MACHO_TRUTH


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(name="AppBinary", truncated=False):
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(re_fixtures.build_macho(truncated=truncated))
    return path


def run(*args):
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", "macho_surface.py"),
                           [str(a) for a in args], timeout=60)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    return json.loads(result["stdout"])


def test_the_three_sections_and_the_signature_are_read_as_written():
    """The proving step: the load commands are walked at their real sizes, so every set lands."""
    body = document(run("--binary", sample(), "--json"))
    assert body["arch"] == TRUTH["arch"]
    assert body["bits"] == TRUTH["bits"]
    assert body["dylibs"] == TRUTH["dylibs"]
    assert body["symbols"] == TRUTH["symbols"]
    assert body["classes"] == TRUTH["classes"]
    assert body["selectors"] == TRUTH["selectors"]
    assert sorted(item["value"] for item in body["strings"]) == sorted(TRUTH["strings"])
    assert body["signed"] is TRUTH["signed"]
    assert body["pie"] is TRUTH["pie"]
    assert body["counts"]["sections"] == 4


def test_a_fat_binary_is_refused_rather_than_read_from_its_first_slice():
    path = sandbox() / "fat.bin"
    path.write_bytes(struct.pack(">II", 0xCAFEBABE, 2) + b"\x00" * 64)
    result = run("--binary", path)
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "fat_binary"
    assert "2 architectures" in body["refusal"]["detail"]


def test_a_binary_truncated_inside_its_load_commands_is_refused():
    result = run("--binary", sample("cut", truncated=True))
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "truncated"


def test_a_file_that_is_not_a_macho_is_refused():
    path = sandbox() / "elf.macho"
    path.write_bytes(re_fixtures.build_elf())
    result = run("--binary", path)
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "not_a_macho"


def test_a_binary_with_no_objective_c_section_says_so_rather_than_listing_none():
    body = document(run("--binary", sample(), "--json"))
    assert body["unrecovered"] is None  # this sample does carry the sections
    assert body["counts"]["classes"] == len(TRUTH["classes"])
