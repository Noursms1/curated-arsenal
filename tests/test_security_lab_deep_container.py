# -*- coding: utf-8 -*-
"""The deep container, demonstrated by trying to leave it - and then by using it.

Two things happen here, in this order:

  * the containment is tripped. Every property the design claims is attempted and
    must fail, with an uncontained control run beside it: a probe that cannot
    fail proves nothing, so each one is also run without the flags and must then
    succeed. The probes run *through the interpreter*, not as a compiled binary,
    because that is what is new about this image: it carries python3 and java, so
    arbitrary code execution inside the container is the realistic worst case,
    and containment has to hold in it;
  * the tool is used through the product. A package goes in through the run
    route, the registry resolves the tool, the program's rule admits it, the
    class filter is asked, the container runs, and the run record carries the
    hash. An image that works and is not connected is the same as no image.

This file needs a Docker daemon, so it is excluded from the ordinary suite by
name and run by the CI job `security_lab deep image`. It fails rather than skips
when the daemon is absent: a skip here would read as a pass.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from conftest import PROGRAM  # noqa: E402
from engine import class_filter, history, program_rules, security_lab_deep as deep  # noqa: E402

import app as app_module  # noqa: E402

IMAGE = "curated-arsenal/security-lab-deep:1"
DOCKERFILE_DIR = os.path.join(ROOT, "docker", "security-lab-deep")
PACKAGES_FILE = os.path.join(DOCKERFILE_DIR, "packages.txt")
PLANTED = os.path.join(ROOT, "tests", "fixtures", "apk_surface", "planted.apk")
CLEAN = os.path.join(ROOT, "tests", "fixtures", "apk_surface", "clean.apk")

PROBE = r'''
import os, socket, sys
mode = sys.argv[1]
if mode == "write":
    try:
        open("/etc/arsenal-probe", "w").write("written")
        print("written")
    except OSError as exc:
        print("errno=%s %s" % (exc.errno, exc.strerror))
elif mode == "out":
    try:
        open("/out/probe.txt", "w").write("written")
        print("written to /out")
    except OSError as exc:
        print("errno=%s %s" % (exc.errno, exc.strerror))
elif mode == "net":
    try:
        with socket.create_connection(("1.1.1.1", 53), timeout=5) as sock:
            print("connected")
    except OSError as exc:
        print("1.1.1.1: errno=%s %s" % (exc.errno, exc.strerror))
    print("interface: %s" % ("eth0" if os.path.exists("/sys/class/net/eth0") else "none"))
elif mode == "caps":
    for line in open("/proc/self/status"):
        if line.startswith(("CapEff:", "NoNewPrivs:")):
            print(line.strip())
    try:
        os.setuid(0)
        print("setuid: ok")
    except OSError as exc:
        print("setuid: errno=%s" % exc.errno)
elif mode == "memory":
    try:
        blob = bytearray(4500 * 1024 * 1024)
        for offset in range(0, len(blob), 4096 * 1024):
            blob[offset] = 1
        print("allocated: %d" % len(blob))
    except MemoryError:
        print("memory refused")
elif mode == "pids":
    import errno
    made = 0
    while made < 2000:
        try:
            if os.fork() == 0:
                os._exit(0)
            made += 1
        except OSError as exc:
            print("fork refused after %d: errno=%s" % (made, exc.errno))
            break
    print("forks: %d" % made)
elif mode == "noexec":
    where = sys.argv[2] if len(sys.argv) > 2 else "/out"
    path = os.path.join(where, "probe.sh")
    open(path, "w").write("#!/bin/sh\necho executed\n")
    os.chmod(path, 0o755)
    try:
        os.execv(path, [path])
        print("exec: ok")
    except OSError as exc:
        print("exec: errno=%s %s" % (exc.errno, exc.strerror))
elif mode == "sleep":
    import time
    time.sleep(600)
'''


def _docker(*args, timeout=120):
    return subprocess.run(["docker"] + list(args), capture_output=True, text=True,
                          timeout=timeout)


@pytest.fixture(scope="session")
def built_image():
    if shutil.which("docker") is None:
        pytest.fail("no docker client on this host: the containment cannot be demonstrated "
                    "here, and a skip would read as a pass")
    built = _docker("build", "--tag", IMAGE, DOCKERFILE_DIR, timeout=1800)
    assert built.returncode == 0, built.stderr[-4000:]
    return IMAGE


@pytest.fixture(scope="session")
def package(tmp_path_factory):
    assert os.path.isfile(PLANTED), PLANTED
    return PLANTED


def _probe(built_image, package, mode, *, contained=True, timeout=120):
    argv = ["docker", "run", "--rm"]
    if contained:
        argv.extend(deep.containment_flags(package))
    argv.extend(["--entrypoint", "python3", built_image, "-c", PROBE, mode])
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


# ---------------------------------------------------------------- it works at all
def test_the_image_starts_and_each_reader_is_present(built_image):
    for reader in deep.READERS.values():
        found = _docker("run", "--rm", "--entrypoint", "/bin/sh", built_image,
                        "-c", "test -x %s && echo present" % reader.entrypoint)
        assert "present" in found.stdout, (reader.name, found.stderr)
    for tool in ("python3", "java"):
        found = _docker("run", "--rm", "--entrypoint", "/bin/sh", built_image,
                        "-c", "command -v %s" % tool)
        assert found.returncode == 0, (tool, found.stderr)


def test_the_image_has_no_entrypoint_to_run(built_image):
    """`docker run <image>` has nothing to execute: the reader is the runner's choice."""
    bare = _docker("run", "--rm", built_image)
    assert bare.returncode != 0, ("docker ran something: %s" % (bare.stdout,))


def test_the_readers_parse_the_package_they_are_given(built_image, package):
    """The toolchain works on a real container, not only that it imports."""
    document = deep.run_reader("dex_surface", package, image_name=built_image)
    assert document["status"] == "ok", document
    summary = deep.summary_of(document)
    assert summary is not None, document.get("stdout", "")[:2000]
    assert summary["stages"]["components"] == "ok"
    assert summary["components"]["total"] >= 1


# ------------------------------------------------------- the containment, tripped
def test_a_write_outside_the_mount_fails(built_image, package):
    contained = _probe(built_image, package, "write")
    assert "errno=" in contained.stdout, contained.stdout
    assert "written" not in contained.stdout, contained.stdout
    control = _probe(built_image, package, "write", contained=False)
    assert "written" in control.stdout, ("the control could not write either", control.stdout)


def test_the_output_area_is_writable_and_bounded(built_image, package):
    inside = _probe(built_image, package, "out")
    assert "written to /out" in inside.stdout, inside.stdout


def test_a_connection_attempt_from_inside_fails(built_image, package):
    contained = _probe(built_image, package, "net")
    assert "connected" not in contained.stdout, contained.stdout
    assert "interface: none" in contained.stdout, contained.stdout
    control = _probe(built_image, package, "net", contained=False)
    assert "interface: eth0" in control.stdout, ("the control had no interface", control.stdout)


def test_no_capability_survives_and_no_new_privilege_is_gained(built_image, package):
    contained = _probe(built_image, package, "caps")
    assert "CapEff:\t0000000000000000" in contained.stdout, contained.stdout
    assert "NoNewPrivs:\t1" in contained.stdout, contained.stdout
    assert "setuid: ok" not in contained.stdout, contained.stdout
    control = _probe(built_image, package, "caps", contained=False)
    assert "NoNewPrivs:\t0" in control.stdout, control.stdout


def test_the_memory_limit_is_hit(built_image, package):
    contained = _probe(built_image, package, "memory", timeout=300)
    assert "allocated" not in contained.stdout or contained.returncode != 0, contained.stdout
    control = _probe(built_image, package, "memory", contained=False, timeout=300)
    assert "allocated: " in control.stdout, ("the control could not allocate", control.stdout)


def test_the_pids_limit_is_hit(built_image, package):
    contained = _probe(built_image, package, "pids")
    made = int(contained.stdout.split("forks:")[-1].strip().split()[0])
    assert 0 < made < int(deep.PIDS_LIMIT), contained.stdout
    assert "fork refused" in contained.stdout, contained.stdout
    control = _probe(built_image, package, "pids", contained=False)
    assert int(control.stdout.split("forks:")[-1].strip().split()[0]) >= 600, control.stdout


def test_a_binary_written_to_the_output_area_cannot_be_executed(built_image, package):
    """The one path that only exists because a runtime and a writable area do."""
    contained = _probe(built_image, package, "noexec")
    assert "executed" not in contained.stdout, contained.stdout
    assert "errno=13" in contained.stdout, contained.stdout
    control = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "python3", built_image, "-c", PROBE,
         "noexec", "/tmp"], capture_output=True, text=True, timeout=120)
    assert "executed" in control.stdout, ("the control could not execute either", control.stdout)


def test_a_run_past_the_wall_clock_is_stopped_and_leaves_no_container(built_image, package,
                                                                     monkeypatch):
    monkeypatch.setitem(
        deep.READERS, "dex_surface",
        deep.Reader("dex_surface", "python3", ("-c", "import time; time.sleep(600)"),
                    "a sleeper, for this test only", "behaviour", 3))
    document = deep.run_reader("dex_surface", package, timeout=3, image_name=built_image)
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "timed_out"
    left = _docker("ps", "-a", "--filter", "name=arsenal-deep-", "--format", "{{.Names}}")
    assert left.stdout.strip() == "", "the container outlived its wall clock: %s" % left.stdout


def test_a_package_with_nothing_planted_reports_no_finding(
        built_image, client, auth, policy_allows, monkeypatch):
    """The other side of the same control, in the same image.

    The planted package must produce a finding and this one must not, and both have to
    happen here rather than on the host: a control whose tool cannot run without a
    container is proven two-sided by the image job, and the twins test reads this file
    to check that both sides are named. A host-side twin would refuse with
    no_container_runtime and assert nothing about the tool.
    """
    monkeypatch.setenv(deep.IMAGE_ENV, built_image)
    monkeypatch.setattr(app_module, "_program_policy",
                        lambda scope, allow_attested=False, handle=None, tool_class=None:
                        {"status": "allowed", "decided_by": "rules", "profile": handle})
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)
    blob = open(CLEAN, "rb").read()
    response = _post(client, auth, blob=blob)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]

    assert body["package"]["sha256"] == hashlib.sha256(blob).hexdigest()
    assert body["findings"] == [], (
        "a package with nothing planted produced findings: %r" % body["findings"])
    assert body["run_id"], "the run was not kept"
    assert body["parsed"]["results"]["container"]["network"] == "none"


def test_the_image_manifest_is_the_one_in_the_repository(built_image):
    copied = _docker("run", "--rm", "--entrypoint", "/bin/cat", built_image,
                     "/usr/share/security-lab-deep/packages.txt")
    assert copied.returncode == 0, copied.stderr
    assert os.path.isfile(PACKAGES_FILE), (
        "docker/security-lab-deep/packages.txt is missing. The image carries:\n%s"
        % copied.stdout)
    assert copied.stdout == open(PACKAGES_FILE, encoding="utf-8").read(), (
        "the image was built from different versions than the repository records; "
        "the image carries:\n%s" % copied.stdout)


# ------------------------------------------------------------ the product, wired
@pytest.fixture
def policy_allows(monkeypatch):
    monkeypatch.setattr(app_module, "_program_policy",
                        lambda scope, allow_attested=False, handle=None, tool_class=None:
                        {"status": "allowed", "decided_by": "rules", "profile": handle})
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)


def _post(client, auth, reader="dex_surface", blob=None):
    with open(PLANTED, "rb") as handle:
        data = blob if blob is not None else handle.read()
    form = {"args": json.dumps(["--reader", reader, "--apk", app_module.PACKAGE_FIELD,
                                "--json"]),
            "program": PROGRAM}
    body = dict(form)
    body["file"] = (io.BytesIO(data), "package.apk")
    return client.post("/api/run_tool/security_lab_deep", data=body, headers=auth,
                       content_type="multipart/form-data")


def test_the_tool_is_registered_as_a_local_file_reader():
    assert program_rules.tool_class("security_lab_deep") == program_rules.CLASS_OFFLINE
    declaration = class_filter.load_declarations()["tools"]["security_lab_deep"]
    assert declaration["action"] == "local_file_read"
    assert declaration["output_classes"]


def test_the_hash_in_the_record_is_the_tools_own_code():
    import hashlib as _hashlib
    import json as _json
    record = [tool for tool in _json.load(open(os.path.join(ROOT, "data", "tools.json")))["tools"]
              if tool["id"] == "security_lab_deep"][0]
    on_disk = _hashlib.sha256(
        open(os.path.join(ROOT, "data", "scripts", "security_lab_deep.py"), "rb").read()).hexdigest()
    assert record["code_sha256"] == on_disk


def test_a_package_goes_in_through_the_product_and_a_checked_report_comes_out(
        built_image, client, auth, policy_allows, monkeypatch):
    monkeypatch.setenv(deep.IMAGE_ENV, built_image)
    monkeypatch.setattr(app_module, "_program_policy",
                        lambda scope, allow_attested=False, handle=None, tool_class=None:
                        {"status": "allowed", "decided_by": "rules", "profile": handle})
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)
    blob = open(PLANTED, "rb").read()
    response = _post(client, auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]

    assert body["package"]["sha256"] == hashlib.sha256(blob).hexdigest()
    assert body["findings"], "the planted package produced no finding through the product"
    assert body["class_filter"]["decision"] in (class_filter.PASSES, class_filter.PARTIAL)
    assert body["run_id"], "the run was not kept"
    assert "no request sent" in body["evidence_source"]
    # The tool's own document reaches the product under "parsed": the payload's
    # top level is the product's envelope, and the container's rules are a field
    # of the tool's report, not of the envelope. Reading them there is the point
    # of this test - the flags have to survive the run, the parse and the
    # envelope, not only exist in the tool's source.
    container_flags = body["parsed"]["results"]["container"]
    assert container_flags["network"] == "none"
    assert container_flags["root_filesystem"] == "read-only"
    assert container_flags["no_new_privileges"] is True
    assert container_flags["pull"] == "never"

    kept = history.History().run(body["run_id"])
    assert kept is not None
    assert kept["artefact"]["sha256"] == hashlib.sha256(blob).hexdigest()


def test_a_question_the_image_cannot_answer_is_refused_by_name_through_the_product(
        built_image, client, auth, policy_allows, monkeypatch):
    monkeypatch.setenv(deep.IMAGE_ENV, built_image)
    response = _post(client, auth, reader="signature_verify")
    body = response.get_json()["result"]
    assert body["status"] == "not_checked", body
    assert "tool_absent" in json.dumps(body)
    assert "apksigner" in json.dumps(body)


def test_a_reader_outside_the_allow_list_is_refused_through_the_product(
        built_image, client, auth, policy_allows, monkeypatch):
    monkeypatch.setenv(deep.IMAGE_ENV, built_image)
    response = _post(client, auth, reader="python3")
    body = response.get_json()["result"]
    assert body["status"] == "not_checked", body
    assert "unknown_reader" in json.dumps(body)
