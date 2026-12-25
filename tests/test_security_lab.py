# -*- coding: utf-8 -*-
"""security_lab: the allow-list is closed, the flags are the ones the design names,
and a run that cannot happen says so instead of reading the file on the host.

Nothing here starts a container. These tests check the command the module builds
and the route that gates it; the container itself is demonstrated in
`tests/test_security_lab_container.py`, which needs a Docker daemon and is run by
the CI job `security_lab image`.

The distinction matters. A test that asserts `--network none` appears in an argv
proves the flag was passed, not that the network is off. What this file can prove
is the part that lives in this repository: that the six names are the whole
vocabulary, that a caller cannot name a binary or append an argument, that the
mount is one file and read-only, that the caps and limits are the designed ones,
and that a missing runtime is a refusal rather than a quiet fallback.
"""
from __future__ import annotations

import inspect
import json
import os
import subprocess

import pytest

from engine import program_rules, security_lab

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

READER_NAMES = ["identify", "strings", "headers", "sections", "symbols", "disassemble"]
BINARIES = {"/usr/bin/identify", "/usr/bin/strings", "/usr/bin/readelf", "/usr/bin/objdump"}


@pytest.fixture(autouse=True)
def _this_host_can_run_containers(monkeypatch):
    """These tests are about the gate and the command, not about this host.

    Whether the machine running them has a daemon is a deployment fact, and
    `engine/availability.py` answers it before the route is reached. Pinning it
    here keeps the file about what it tests; the availability answer itself has its
    own tests in tests/test_availability.py.
    """
    from engine import availability

    monkeypatch.setattr(
        availability, "probe",
        lambda tool_id=None, refresh=False: {"available": True, "declared": True,
                                            "runtime": "container", "mode": "local",
                                            "reason": None})
    yield


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    return str(path)


class FakeDocker:
    """A docker client that records what it was asked and answers what it is told."""

    def __init__(self, run_result=None, image_id="sha256:" + "a" * 64, timeout=False,
                 container_exists=False):
        self.calls = []
        self.run_result = run_result
        self.image_id = image_id
        self.timeout = timeout
        # Whether the daemon still has the named container. A list answers one
        # question per call and then repeats its last answer, which is how a
        # container that appears after the first kill is modelled.
        self.container_exists = container_exists

    def _exists(self):
        if isinstance(self.container_exists, list):
            if len(self.container_exists) > 1:
                return self.container_exists.pop(0)
            return self.container_exists[0] if self.container_exists else False
        return bool(self.container_exists)

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[1:3] == ["container", "inspect"]:
            return subprocess.CompletedProcess(argv, 0 if self._exists() else 1, "", "")
        if argv[1:3] == ["image", "inspect"]:
            if self.image_id is None:
                return subprocess.CompletedProcess(argv, 1, "", "No such image")
            return subprocess.CompletedProcess(argv, 0, self.image_id + "\n", "")
        if self.timeout:
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout") or 60)
        result = self.run_result
        if result is None:
            return subprocess.CompletedProcess(argv, 0, "out", "")
        return subprocess.CompletedProcess(argv, result[0], result[1], result[2])

    def run_argv(self):
        return next(call for call in self.calls if call[1] == "run")


# --------------------------------------------------------------- the allow-list
def test_the_allow_list_is_the_six_named_readers():
    assert security_lab.readers() == READER_NAMES
    assert set(security_lab.READERS) == set(READER_NAMES)


def test_every_reader_is_one_of_the_four_allow_listed_binaries():
    binaries = {reader.binary for reader in security_lab.READERS.values()}
    assert binaries == BINARIES, binaries
    # headers, sections and symbols are three readings of readelf, not three tools.
    assert len(security_lab.READERS) == 6
    assert len(binaries) == 4


@pytest.mark.parametrize("name", ["sh", "bash", "/bin/sh", "../bin/sh", "strings; id",
                                  "docker", "python3", "", None, "STRINGS"])
def test_a_reader_outside_the_list_is_refused_before_any_container(name, sample):
    with pytest.raises(security_lab.LabRefused) as raised:
        security_lab.docker_argv(name, sample)
    assert raised.value.refusal == "unknown_reader"
    assert raised.value.detail.startswith("Not an allow-listed reader")


def test_there_is_no_parameter_that_names_a_binary_or_an_argument():
    """The closure is structural: no argument of the public API takes a command.

    A parameter added later for a "custom binary" would show up here as a name
    this test does not know, which is the review gate the design asks for.
    """
    assert set(inspect.signature(security_lab.run_reader).parameters) == {
        "reader", "target_path", "timeout", "image_name"}
    assert set(inspect.signature(security_lab.docker_argv).parameters) == {
        "reader", "target_path", "timeout", "image_name", "container"}
    for name in ("argv", "args", "command", "binary", "entrypoint", "shell"):
        assert name not in inspect.signature(security_lab.run_reader).parameters
        assert name not in inspect.signature(security_lab.docker_argv).parameters


def test_the_readers_carry_no_placeholder_a_caller_could_fill():
    for reader in security_lab.READERS.values():
        assert all("{" not in token for token in reader.args), reader.name


# ------------------------------------------------------------------ the command
def test_the_command_is_the_designed_one(sample):
    argv = security_lab.docker_argv("strings", sample)
    assert argv[:2] == ["docker", "run"]
    assert "--name" in argv
    for flag, value in (
        ("--network", "none"),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--memory", "256m"),
        ("--memory-swap", "256m"),
        ("--pids-limit", "64"),
        ("--user", "65534:65534"),
        ("--workdir", "/target"),
        ("--pull", "never"),
    ):
        index = argv.index(flag)
        assert argv[index + 1] == value, flag
    assert "--read-only" in argv
    # No privileged run, no capability added back, no second mount.
    assert "--privileged" not in argv
    assert "--cap-add" not in argv
    assert "-v" not in argv and "--volume" not in argv
    assert argv.count("--mount") == 1


def test_the_mount_is_one_file_and_read_only(sample):
    argv = security_lab.docker_argv("headers", sample)
    mount = argv[argv.index("--mount") + 1]
    assert mount.startswith("type=bind,source=")
    assert mount.endswith("destination=/target/sample.bin,readonly")
    # The source is the file, not its directory: the container sees one file.
    assert os.path.dirname(sample) not in mount.split("destination=")[0].replace(
        "source=%s" % os.path.realpath(sample), "")
    assert "sample.bin" in mount


def test_the_entrypoint_and_arguments_come_from_the_table(sample):
    for name in READER_NAMES:
        argv = security_lab.docker_argv(name, sample)
        entrypoint = argv[argv.index("--entrypoint") + 1]
        reader = security_lab.READERS[name]
        assert entrypoint == reader.binary
        # image, then the reader's own arguments, then the target and nothing else
        image_at = argv.index(security_lab.image())
        assert argv[image_at + 1: image_at + 1 + len(reader.args)] == list(reader.args)
        assert argv[-1] == "/target/sample.bin"
        assert argv[image_at + 1:] == list(reader.args) + ["/target/sample.bin"]


def test_the_target_name_is_reduced_to_a_plain_filename(tmp_path):
    for spelling, expected in (
        ("sample.bin", "sample.bin"),
        ("../../etc/passwd", "passwd"),
        ("a b;c.bin", "abc.bin"),
        ("", "target"),
        ("..", "target"),
    ):
        assert security_lab.target_name(spelling) == expected, spelling


def test_the_host_path_never_reaches_the_command_after_the_mount(sample):
    argv = security_lab.docker_argv("symbols", sample)
    image_at = argv.index(security_lab.image())
    assert os.path.dirname(sample) not in " ".join(argv[image_at:])


# -------------------------------------------------------------------- the limits
def test_the_timeout_is_clamped_and_never_above_the_design():
    assert security_lab.timeout_for(None) == security_lab.DEFAULT_TIMEOUT == 60
    assert security_lab.timeout_for(10 ** 6) == 60
    assert security_lab.timeout_for(5) == 5
    assert security_lab.timeout_for(0) == 1
    assert security_lab.timeout_for(-5) == 1
    assert security_lab.timeout_for("nonsense") == 60


def test_an_input_over_the_cap_is_refused_before_docker_is_called(tmp_path, monkeypatch):
    big = tmp_path / "big.bin"
    with open(big, "wb") as handle:
        handle.truncate(security_lab.MAX_INPUT_BYTES + 1)
    monkeypatch.setattr(security_lab, "available", lambda: True)
    docker = FakeDocker()
    monkeypatch.setattr(security_lab.subprocess, "run", docker)
    document = security_lab.run_reader("strings", str(big))
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "input_too_large"
    assert docker.calls == []


def test_a_file_that_is_not_there_is_refused(tmp_path):
    document = security_lab.run_reader("strings", str(tmp_path / "absent.bin"))
    assert document["refusal"]["class"] == "not_a_local_file"


def test_no_container_runtime_is_a_refusal_and_never_a_host_read(sample, monkeypatch):
    monkeypatch.setattr(security_lab.shutil, "which", lambda name: None)
    called = []
    monkeypatch.setattr(security_lab.subprocess, "run", lambda *a, **k: called.append(a))
    document = security_lab.run_reader("strings", sample)
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "no_container_runtime"
    assert "Nothing was read" in document["refusal"]["detail"]
    assert called == []


# ------------------------------------------------------------------ what it reports
def test_a_successful_read_reports_the_output_and_the_image(sample, monkeypatch):
    monkeypatch.setattr(security_lab, "available", lambda: True)
    docker = FakeDocker(run_result=(0, "strings output\n", ""))
    monkeypatch.setattr(security_lab.subprocess, "run", docker)
    document = security_lab.run_reader("strings", sample, timeout=5)
    assert document["status"] == "ok"
    assert document["exit_code"] == 0
    assert document["stdout"] == "strings output\n"
    assert document["image_id"].startswith("sha256:")
    assert document["limits"]["timeout_seconds"] == 5
    assert document["containment"]["network"] == "none"
    # The command that actually ran is the designed one.
    assert docker.run_argv()[1] == "run"
    assert docker.run_argv()[-1] == "/target/sample.bin"


def test_a_reader_that_fails_is_a_failed_read_not_a_clean_file(sample, monkeypatch):
    monkeypatch.setattr(security_lab, "available", lambda: True)
    monkeypatch.setattr(security_lab.subprocess, "run",
                        FakeDocker(run_result=(1, "", "objdump: file format not recognized")))
    document = security_lab.run_reader("disassemble", sample)
    assert document["status"] == "failed"
    assert document["refusal"]["class"] == "runtime_error"
    assert document["exit_code"] == 1
    assert "not recognized" in document["stderr"]


def test_a_missing_image_is_a_refusal_not_a_pull(sample, monkeypatch):
    monkeypatch.setattr(security_lab, "available", lambda: True)
    docker = FakeDocker(run_result=(125, "", "Error response from daemon: No such image: x"))
    monkeypatch.setattr(security_lab.subprocess, "run", docker)
    document = security_lab.run_reader("strings", sample)
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "image_absent"
    assert "--pull" in docker.run_argv()
    assert docker.run_argv()[docker.run_argv().index("--pull") + 1] == "never"


def test_a_run_past_its_wall_clock_is_stopped_by_name(sample, monkeypatch):
    """The client is not the container: a client killed at its clock leaves it running."""
    monkeypatch.setattr(security_lab, "available", lambda: True)
    docker = FakeDocker(timeout=True)
    monkeypatch.setattr(security_lab.subprocess, "run", docker)
    document = security_lab.run_reader("disassemble", sample, timeout=3)
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "timed_out"
    name = docker.run_argv()[docker.run_argv().index("--name") + 1]
    assert name.startswith("arsenal-lab-")
    assert ["docker", "kill", name] in docker.calls
    assert ["docker", "rm", "-f", name] in docker.calls


def test_a_container_that_appears_after_the_first_kill_is_still_stopped(sample, monkeypatch):
    """The client can be killed before the daemon has created the container.

    The first kill then answers "no such container" and a single attempt returns,
    while the container appears a moment later and outlives its wall clock. That
    is the shape of the failure seen on a cold CI runner: the containment test
    passed twice, then failed on a docs-only commit, and the leftover it checked
    for is exactly what one attempt leaves behind. The kill is retried until the
    daemon no longer knows the name, and this test is what holds it there.
    """
    monkeypatch.setattr(security_lab, "available", lambda: True)
    # The daemon's answers are scripted, so the test cannot depend on timing: the
    # first look says the name does not exist, the second knows the container, the
    # third says it is gone. The loop's own sleep is replaced, so nothing waits,
    # and the clock is advanced by hand so a deadline cannot decide the outcome.
    docker = FakeDocker(timeout=True, container_exists=[False, True, False])
    monkeypatch.setattr(security_lab.subprocess, "run", docker)
    slept = []
    monkeypatch.setattr(security_lab.time, "sleep", lambda seconds: slept.append(seconds))
    ticks = {"now": 1000.0}

    def tick():
        ticks["now"] += 0.05
        return ticks["now"]

    monkeypatch.setattr(security_lab.time, "time", tick)
    document = security_lab.run_reader("disassemble", sample, timeout=3)
    assert document["refusal"]["class"] == "timed_out"
    name = docker.run_argv()[docker.run_argv().index("--name") + 1]
    kills = [call for call in docker.calls if call[1] == "kill"]
    looks = [call for call in docker.calls if call[1:3] == ["container", "inspect"]]
    # One pass per scripted answer: kill, look, kill, look, kill, look. Three
    # kills is the retry working; one kill is the race coming back.
    assert len(kills) == 3, "one kill against a name that does not exist yet stops nothing"
    assert len(looks) == 3
    assert all(call[2] == name for call in kills)
    # It ended because the container went, not because a clock ran out: the fake
    # clock advanced by a fraction of the settle window and the sleep never waited.
    assert ticks["now"] < 1000.0 + security_lab.KILL_SETTLE_SECONDS
    assert slept == [0.2, 0.2]


def test_output_is_capped_and_the_cut_is_stated(sample, monkeypatch):
    monkeypatch.setattr(security_lab, "available", lambda: True)
    huge = "x" * (security_lab.MAX_OUTPUT_BYTES + 1000)
    monkeypatch.setattr(security_lab.subprocess, "run", FakeDocker(run_result=(0, huge, "")))
    document = security_lab.run_reader("strings", sample)
    assert document["truncated"] is True
    assert len(document["stdout"]) == security_lab.MAX_OUTPUT_BYTES


# ----------------------------------------------------------------------- the gate
class FakeScope:
    """What engine.hackerone_api returns, in the shape the gate reads."""

    def __init__(self, policy=""):
        from engine.scope import parse_assets

        self.assets = parse_assets(["in-scope.test"])
        self.out_of_scope = []
        self.policy = policy
        self.instructions = []
        self.other_assets = {}
        self.fetched_at = "2026-12-21T00:00:00.000Z"

    def detail_for(self, label):
        return {}


def _fake_lookup(policy):
    scope = FakeScope(policy)

    def lookup(program):
        return scope

    return lookup


@pytest.fixture
def local_file():
    from engine import runner

    path = os.path.join(runner.work_dir(), "sample.bin")
    with open(path, "wb") as handle:
        handle.write(b"\x7fELF" + b"\x00" * 60)
    return path


def _run(client, auth, path, **body):
    payload = {"args": ["--reader", "strings", "--file", path]}
    payload.update(body)
    return client.post("/api/run_tool/security_lab", json=payload, headers=auth)


def test_the_registry_classes_the_tool_as_offline():
    assert program_rules.tool_class("security_lab") == program_rules.CLASS_OFFLINE


def test_a_local_file_run_with_no_program_is_refused(client, auth, local_file):
    """The hole this closes: a file has no scope entry, so nothing used to be asked."""
    response = _run(client, auth, local_file)
    assert response.status_code == 400, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "program_required"


def test_a_local_file_run_passes_the_programs_rule(client, auth, local_file, monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
    import app as app_module

    asked = {}

    def allowed(scope, allow_attested=False, handle=None, tool_class=None):
        asked["tool_class"] = tool_class
        return {"status": "allowed", "decided_by": "rules", "profile": handle}

    monkeypatch.setattr(app_module, "_program_policy", allowed)
    monkeypatch.setattr(app_module, "_hackerone_lookup",
                        lambda: _fake_lookup("Automated scanning of in-scope assets is permitted."))
    monkeypatch.setattr(app_module.runner, "run_tool", lambda *a, **k: {
        "status": "ok", "stdout": "{}", "stderr": "", "exit_code": 0,
        "timed_out": False, "missing_dependency": None, "duration_ms": 1})
    response = _run(client, auth, local_file, program="test-program")
    assert response.status_code == 200, response.get_data(as_text=True)
    assert asked["tool_class"] == program_rules.CLASS_OFFLINE


def test_a_program_that_accepts_reports_only_refuses_the_read(client, auth, local_file,
                                                             monkeypatch):
    """A program that accepts no testing has not accepted this either."""
    import app as app_module

    policy = ("This program accepts vulnerability reports only. Please do not test "
              "any of our systems.")
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: _fake_lookup(policy))
    response = _run(client, auth, local_file, program="test-program")
    assert response.status_code == 403, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "policy_blocked"


def test_the_route_runs_it_through_the_runner_and_never_on_the_host(client, auth,
                                                                   local_file, monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
    """End to end: the gate lets it through, and the tool refuses for its environment.

    The tool is a child process, so nothing patched in this process reaches it: what
    the child does is what a deployment would do. Two refusals are honest here and
    they are the only two - a host with no runtime, and a host with a runtime but no
    image, because a run never pulls one. A run that read the file on the host
    instead would be the boundary gone, and this is the test that says which
    happened.
    """
    import app as app_module

    monkeypatch.setattr(app_module, "_hackerone_lookup",
                        lambda: _fake_lookup("Automated scanning of in-scope assets is permitted."))
    monkeypatch.setenv(security_lab.IMAGE_ENV, "curated-arsenal/security-lab:absent-in-this-test")
    response = _run(client, auth, local_file, program="test-program")
    # The route answers a tool's non-zero exit with 502, the same as for every
    # other tool in the catalogue: the run did not produce a result.
    assert response.status_code == 502, response.get_data(as_text=True)
    text = json.dumps(response.get_json())
    assert ("no_container_runtime" in text) or ("image_absent" in text), text
    assert "Nothing was read" in text
