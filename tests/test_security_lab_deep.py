# -*- coding: utf-8 -*-
"""The deep environment's command, its allow-list and its refusals.

What is checked here is the part that can be checked without a daemon: the argv
this module builds, the names it refuses, the caps it will not let a caller
raise, and the questions the allow-list has to answer. Whether the flags work is
not a claim this file makes - that is
`tests/test_security_lab_deep_container.py`, which trips each one inside a real
container, and a test that only asserts a flag was passed is not evidence that
the flag does anything.
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

from engine import security_lab_deep as deep


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "package.apk"
    path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    return str(path)


def test_the_allow_list_is_the_three_named_readers():
    assert deep.readers() == ["dex_surface", "manifest", "decompile"]


def test_every_reader_is_a_wrapper_in_the_image_and_takes_no_arguments():
    for name, reader in deep.READERS.items():
        assert reader.entrypoint.startswith("/opt/security-lab-deep/"), name
        assert reader.args == (), name
        assert reader.question, name
        assert reader.answers, name


@pytest.mark.parametrize("name", ["strings", "headers", "identify", "python3", "sh"])
def test_a_reader_outside_the_list_is_refused_before_any_container(name, sample):
    with pytest.raises(deep.LabRefused) as refused:
        deep.docker_argv(name, sample)
    assert refused.value.refusal == "unknown_reader"
    assert "dex_surface" in refused.value.detail


def test_a_question_the_image_cannot_answer_is_refused_by_name(sample):
    """The gap is loud: the refusal names the tool and the question."""
    for name, row in deep.ABSENT.items():
        with pytest.raises(deep.LabRefused) as refused:
            deep.docker_argv(name, sample)
        assert refused.value.refusal == "tool_absent"
        assert row["tool"].split(" ")[0] in refused.value.detail
        assert row["question"] in refused.value.detail


def test_every_question_has_a_reader_and_every_absent_tool_a_question():
    table = deep.questions()
    assert set(table) == {"components", "config", "behaviour", "signing"}
    for question, row in table.items():
        assert row["readers"], question
        for name in row["readers"]:
            assert name in deep.READERS
        for name in row["absent"]:
            assert deep.ABSENT[name]["question"] == question
    # A question answered by a reader that is not in the image is not answered.
    for name in deep.absent_readers():
        assert name not in deep.READERS


def test_there_is_no_parameter_that_names_a_binary_or_an_argument():
    """The only thing a caller can put on the command line is the file."""
    source = open(deep.__file__, encoding="utf-8").read()
    for forbidden in ("--entrypoint\" % ", "shell=True"):
        assert forbidden not in source
    argv = deep.docker_argv("dex_surface", __file__)
    assert argv[-1].startswith(deep.TARGET_DIR + "/")


def test_the_command_is_the_designed_one(sample):
    argv = deep.docker_argv("dex_surface", sample)
    assert argv[:2] == [deep.DOCKER, "run"]
    joined = " ".join(argv)
    for flag in ("--network none", "--read-only", "--cap-drop ALL",
                 "--security-opt no-new-privileges", "--memory %s" % deep.MEMORY_LIMIT,
                 "--memory-swap %s" % deep.MEMORY_LIMIT,
                 "--pids-limit %s" % deep.PIDS_LIMIT,
                 "--user %s" % deep.UNPRIVILEGED, "--pull never"):
        assert flag in joined, flag
    assert "--entrypoint /opt/security-lab-deep/dex_surface.py" in joined
    assert argv[-1] == "%s/%s" % (deep.TARGET_DIR, "package.apk")


def test_the_output_area_is_a_bounded_tmpfs_and_cannot_execute(sample):
    joined = " ".join(deep.docker_argv("decompile", sample))
    assert "--tmpfs %s:rw,size=%s,noexec,nosuid,nodev,mode=1777" % (
        deep.OUT_DIR, deep.OUT_LIMIT) in joined


def test_the_mount_is_one_file_and_read_only(sample):
    joined = " ".join(deep.docker_argv("manifest", sample))
    assert "type=bind" in joined and "readonly" in joined
    assert os.path.realpath(sample) in joined


def test_the_target_name_is_reduced_to_a_plain_filename(tmp_path):
    nasty = tmp_path / "..weird name$(id).apk"
    nasty.write_bytes(b"x")
    assert deep.target_name(str(nasty)) == "weirdnameid.apk"


def test_the_host_path_never_reaches_the_command_after_the_mount(sample):
    argv = deep.docker_argv("dex_surface", sample)
    assert argv[-1].count(os.path.realpath(sample)) == 0
    assert sum(1 for part in argv if os.path.realpath(sample) in part) == 1


def test_the_timeout_is_the_readers_and_never_above_the_design():
    assert deep.timeout_for("decompile") == deep.READERS["decompile"].timeout
    assert deep.timeout_for("dex_surface") == deep.READERS["dex_surface"].timeout
    assert deep.timeout_for("decompile", 10 ** 6) == deep.MAX_TIMEOUT
    assert deep.timeout_for("dex_surface", 0) == 1
    assert deep.timeout_for("dex_surface", "nonsense") == deep.READERS["dex_surface"].timeout


def test_an_input_over_the_cap_is_refused_before_docker_is_called(tmp_path, monkeypatch):
    path = tmp_path / "big.apk"
    with open(path, "wb") as handle:
        handle.truncate(deep.MAX_INPUT_BYTES + 1)
    called = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: called.append(a))
    document = deep.run_reader("dex_surface", str(path))
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "input_too_large"
    assert called == []


def test_a_file_that_is_not_there_is_refused(tmp_path):
    document = deep.run_reader("dex_surface", str(tmp_path / "absent.apk"))
    assert document["refusal"]["class"] == "not_a_local_file"


def test_no_container_runtime_is_a_refusal_and_never_a_host_read(sample, monkeypatch):
    monkeypatch.setattr(deep, "available", lambda: False)
    document = deep.run_reader("dex_surface", sample)
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "no_container_runtime"
    assert "Nothing was read" in document["refusal"]["detail"]


def test_an_absent_tool_reaches_the_caller_as_a_refusal_not_a_crash(sample, monkeypatch):
    monkeypatch.setattr(deep, "available", lambda: True)
    document = deep.run_reader("signature_verify", sample)
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "tool_absent"
    assert "apksigner" in document["refusal"]["detail"]


def test_a_missing_image_is_a_refusal_not_a_pull(sample, monkeypatch):
    monkeypatch.setattr(deep, "available", lambda: True)
    monkeypatch.setattr(deep, "image_identity", lambda name=None: None)

    class Completed:
        returncode = 125
        stdout = ""
        stderr = "Unable to find image 'x:1' locally"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Completed())
    document = deep.run_reader("dex_surface", sample)
    assert document["refusal"]["class"] == "image_absent"


def test_output_is_capped_and_the_cut_is_stated(sample, monkeypatch):
    monkeypatch.setattr(deep, "available", lambda: True)
    monkeypatch.setattr(deep, "image_identity", lambda name=None: None)

    class Completed:
        returncode = 0
        stdout = "x" * (deep.MAX_OUTPUT_BYTES + 10)
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Completed())
    document = deep.run_reader("dex_surface", sample)
    assert document["status"] == "ok"
    assert document["truncated"] is True
    assert len(document["stdout"].encode()) == deep.MAX_OUTPUT_BYTES


def test_a_summary_that_is_not_json_is_not_read_as_an_empty_package(sample):
    document = {"status": "ok", "stdout": "not json"}
    assert deep.summary_of(document) is None
    assert deep.summary_of({"status": "refused"}) is None
    assert deep.summary_of({"status": "ok", "stdout": json.dumps({"a": 1})}) == {"a": 1}
