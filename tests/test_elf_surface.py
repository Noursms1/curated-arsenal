# -*- coding: utf-8 -*-
"""The ELF surface, checked against a binary this repository wrote itself.

The sample is built field by field in `tests/re_fixtures.py`, so the symbol table,
the imports, the strings and the hardening flags are known rather than observed.
The second build is the same layout without the hardening, and the tool has to
report every flag absent on it - which is what a parser that prints defaults
cannot do.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402

TRUTH = re_fixtures.ELF_TRUTH


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(name="libapp.so", **flags):
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(re_fixtures.build_elf(**flags))
    return path


def run(*args):
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", "elf_surface.py"),
                           [str(a) for a in args], timeout=60)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    return json.loads(result["stdout"])


def test_the_symbols_strings_and_hardening_are_what_the_builder_put_there():
    """The proving step: every set exact, and every flag set by construction."""
    body = document(run("--binary", sample(), "--json"))
    assert body["arch"] == TRUTH["arch"]
    assert body["bits"] == TRUTH["bits"]
    assert body["endian"] == TRUTH["endian"]
    assert sorted(body["exports"][i]["name"] for i in range(len(body["exports"]))) == sorted(TRUTH["exports"])
    assert sorted(body["imports"]) == sorted(TRUTH["imports"])
    assert body["jni_exports"] == TRUTH["jni_exports"]
    assert sorted(item["value"] for item in body["strings"]) == sorted(TRUTH["strings"])
    assert sorted(item["name"] for item in body["dangerous_imports"]) == TRUTH["dangerous"]
    assert body["hardening"] == TRUTH["hardening"]
    for item in body["strings"]:
        assert item["section"] == ".rodata"


def test_the_unhardened_build_reports_every_flag_absent():
    weak = sample("libapp-weak.so", pie=False, nx=False, canary=False, bind_now=False, relro=False)
    body = document(run("--binary", weak, "--json"))
    assert body["hardening"] == {"pie": False, "nx": False, "canary": False,
                                 "bind_now": False, "relro": False}
    assert body["type"] == "EXEC"
    assert "__stack_chk_fail" not in body["imports"]


def test_the_strings_offsets_point_at_the_strings():
    path = sample()
    blob = path.read_bytes()
    body = document(run("--binary", path, "--json"))
    for item in body["strings"]:
        assert blob[item["offset"]:item["offset"] + len(item["value"])] == item["value"].encode()


def test_a_truncated_binary_is_refused():
    path = sandbox() / "cut.so"
    path.write_bytes(re_fixtures.build_elf()[:200])
    result = run("--binary", path)
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "truncated"


def test_a_file_that_is_not_an_elf_is_refused():
    path = sandbox() / "notelf.bin"
    path.write_bytes(b"MZ" + b"\x00" * 200)
    result = run("--binary", path)
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "not_an_elf"


def test_a_stripped_binary_says_its_exports_are_unknown_instead_of_none():
    """No symbol table is not the same answer as no exports."""
    blob = bytearray(re_fixtures.build_elf())
    # Zero the section header table pointer: the binary then has no sections at all.
    blob[40:48] = (0).to_bytes(8, "little")
    blob[60:62] = (0).to_bytes(2, "little")
    path = sandbox() / "stripped.so"
    path.write_bytes(bytes(blob))
    body = document(run("--binary", path, "--json"))
    assert body["exports"] == []
    assert body["unrecovered"], "a stripped binary must say its exports are unknown"
    assert "symbol table" in body["unrecovered"]
