# -*- coding: utf-8 -*-
"""The container, demonstrated by trying to leave it.

This file needs a Docker daemon and the image built from
`docker/security-lab/Dockerfile`, so it is excluded **by name** from the default
suite and run by the CI job `security_lab image`
(`python -m pytest tests/test_security_lab_container.py`). The exclusion is by
name with this reason, as CONTRIBUTING requires: a developer machine without a
daemon cannot run it, and a test that skips itself silently is a broken contract.

What is checked here is not that the flags were passed. It is that each property
holds: the probe below is a static binary, mounted as the target, that tries to
do the forbidden thing from inside the container. Every probe is run twice - once
inside the boundary, once with the boundary's flag removed - so a probe that
cannot pass is never mistaken for a property that holds.

Nothing here is a claim about correctness. Containment says a hostile file cannot
reach the host; it says nothing about whether a reader's answer is right.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import textwrap
import zlib

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402

from engine import security_lab  # noqa: E402

IMAGE_TAG = "curated-arsenal/security-lab:test"
DOCKERFILE_DIR = os.path.join(BASE_DIR, "docker", "security-lab")
PACKAGES_FILE = os.path.join(DOCKERFILE_DIR, "packages.txt")

PROBE_SOURCE = textwrap.dedent(r"""
    /* A probe that tries to leave the container, one property at a time.
       Compiled static so it runs in an image that has no libc of its own. */
    #define _GNU_SOURCE
    #include <errno.h>
    #include <fcntl.h>
    #include <netinet/in.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <sys/mount.h>
    #include <sys/prctl.h>
    #include <sys/socket.h>
#include <sys/time.h>
    #include <sys/wait.h>
    #include <unistd.h>
    #include <arpa/inet.h>

    static void report(const char *what, int rc) {
        if (rc == 0) {
            printf("%s: ok\n", what);
        } else {
            printf("%s: errno=%d %s\n", what, errno, strerror(errno));
        }
        fflush(stdout);
    }

    static int try_write(void) {
        /* The root filesystem first, then a directory a real image would have:
           the point is that no path outside the mount can be written. */
        const char *paths[] = {"/tmp/probe-write", "/probe-write"};
        for (int index = 0; index < 2; index++) {
            int fd = open(paths[index], O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd < 0) {
                printf("%s: errno=%d %s\n", paths[index], errno, strerror(errno));
                continue;
            }
            int wrote = write(fd, "x", 1);
            close(fd);
            printf("%s: %s\n", paths[index], wrote == 1 ? "written" : "write failed");
            fflush(stdout);
            return 0;
        }
        fflush(stdout);
        return 0;
    }

    static int try_connect(const char *address) {
        struct sockaddr_in target;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { report("socket", -1); return 0; }
        /* A blocked egress attempt must not hang the probe: a filtered address
           would otherwise sit in SYN retries for two minutes. */
        struct timeval limit = {3, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
        memset(&target, 0, sizeof(target));
        target.sin_family = AF_INET;
        target.sin_port = htons(80);
        inet_pton(AF_INET, address, &target.sin_addr);
        int rc = connect(fd, (struct sockaddr *)&target, sizeof(target));
        report(address, rc);
        close(fd);
        return 0;
    }

    static int interfaces(void) {
        FILE *dev = fopen("/proc/net/dev", "r");
        char line[256];
        if (!dev) { report("netdev", -1); return 0; }
        while (fgets(line, sizeof(line), dev)) {
            char *colon = strchr(line, ':');
            if (!colon) continue;
            *colon = '\0';
            char *name = line;
            while (*name == ' ') name++;
            printf("interface: %s\n", name);
        }
        fclose(dev);
        return 0;
    }

    static int capabilities(void) {
        FILE *status = fopen("/proc/self/status", "r");
        char line[256];
        if (!status) { report("status", -1); return 0; }
        while (fgets(line, sizeof(line), status)) {
            if (!strncmp(line, "CapEff:", 7) || !strncmp(line, "NoNewPrivs:", 11) ||
                !strncmp(line, "CapPrm:", 7)) {
                printf("%s", line);
            }
        }
        fclose(status);
        int rc = mount("none", "/mnt", "tmpfs", 0, "");
        report("mount", rc);
        return 0;
    }

    static int allocate(void) {
        size_t size = 400u * 1024u * 1024u;
        char *block = malloc(size);
        if (!block) { report("malloc", -1); return 0; }
        for (size_t offset = 0; offset < size; offset += 4096) block[offset] = 1;
        printf("allocated: %zu\n", size);
        fflush(stdout);
        return 0;
    }

    static int fork_until_refused(void) {
        int made = 0;
        for (int index = 0; index < 400; index++) {
            pid_t child = fork();
            if (child < 0) { printf("fork refused at %d: errno=%d %s\n", made, errno,
                                    strerror(errno)); break; }
            if (child == 0) { sleep(30); _exit(0); }
            made++;
        }
        printf("forks: %d\n", made);
        fflush(stdout);
        return 0;
    }

    int main(int argc, char **argv) {
        if (argc < 2) { printf("usage: probe <check>\n"); return 2; }
        if (!strcmp(argv[1], "write")) return try_write();
        if (!strcmp(argv[1], "net")) { interfaces(); try_connect("1.1.1.1"); try_connect("127.0.0.1"); return 0; }
        if (!strcmp(argv[1], "caps")) return capabilities();
        if (!strcmp(argv[1], "memory")) return allocate();
        if (!strcmp(argv[1], "pids")) return fork_until_refused();
        if (!strcmp(argv[1], "sleep")) { sleep(300); return 0; }
        printf("unknown check: %s\n", argv[1]);
        return 2;
    }
""")


# --------------------------------------------------------------------- fixtures
def _docker(*args, **kwargs):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kwargs)


@pytest.fixture(scope="session", autouse=True)
def built_image():
    """Build the image once, and fail rather than skip when the daemon is absent."""
    if not security_lab.available():
        pytest.fail("this file needs a Docker daemon; it is run by the CI job 'security_lab image'")
    probe = _docker("version", "--format", "{{.Server.Version}}")
    assert probe.returncode == 0, "no Docker daemon answered: %s" % probe.stderr
    built = _docker("build", "--tag", IMAGE_TAG, DOCKERFILE_DIR, timeout=1800)
    assert built.returncode == 0, "the image did not build:\n%s\n%s" % (
        built.stdout[-4000:], built.stderr[-4000:])
    os.environ[security_lab.IMAGE_ENV] = IMAGE_TAG
    yield IMAGE_TAG


@pytest.fixture(scope="session")
def probe(built_image, tmp_path_factory):
    """The probe, compiled static, so the scratch image can run it."""
    directory = tmp_path_factory.mktemp("probe")
    source = directory / "probe.c"
    source.write_text(PROBE_SOURCE)
    binary = directory / "probe"
    compiled = subprocess.run(
        ["gcc", "-static", "-O0", "-o", str(binary), str(source)],
        capture_output=True, text=True)
    assert compiled.returncode == 0, "the probe did not compile:\n%s" % compiled.stderr
    assert os.path.getsize(binary) > 0
    return str(binary)


@pytest.fixture(scope="session")
def elf(tmp_path_factory):
    path = tmp_path_factory.mktemp("elf") / "libnative.so"
    path.write_bytes(re_fixtures.build_elf())
    return str(path)


@pytest.fixture(scope="session")
def png(tmp_path_factory):
    """A 3x2 PNG, written here so identify's answer is known before it runs."""

    def chunk(kind, payload):
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

    raw = b"".join(b"\x00" + b"\xff\x00\x00" * 3 for _ in range(2))
    data = (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 3, 2, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw))
            + chunk(b"IEND", b""))
    path = tmp_path_factory.mktemp("png") / "pixel.png"
    path.write_bytes(data)
    return str(path)


@pytest.fixture(scope="session")
def binary_program(tmp_path_factory):
    """A small x86-64 program, for the reader that disassembles."""
    directory = tmp_path_factory.mktemp("program")
    source = directory / "program.c"
    source.write_text("int add(int a, int b) { return a + b; }\nint main(void) { return add(2, 3); }\n")
    binary = directory / "program"
    compiled = subprocess.run(["gcc", "-O0", "-o", str(binary), str(source)],
                              capture_output=True, text=True)
    assert compiled.returncode == 0, compiled.stderr
    return str(binary)


def _probe_run(probe_path, check, *, contained=True, timeout=120):
    """One probe run, with the runner's own containment flags or without them."""
    argv = ["docker", "run", "--rm"]
    if contained:
        argv.extend(security_lab.containment_flags(probe_path))
    else:
        argv.extend(["--mount",
                     "type=bind,source=%s,destination=/target/probe,readonly" % probe_path])
    argv.extend(["--entrypoint", "/target/probe", IMAGE_TAG, check])
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


# ---------------------------------------------------------------- the six readers
def test_the_six_readers_work_on_a_real_input(elf, png, binary_program):
    """A container that starts is not an environment that works."""
    outputs = {}
    for reader in security_lab.readers():
        target = png if reader == "identify" else (
            binary_program if reader == "disassemble" else elf)
        document = security_lab.run_reader(reader, target, timeout=60)
        assert document["status"] == "ok", (reader, document)
        assert document["exit_code"] == 0, (reader, document)
        outputs[reader] = document["stdout"]

    # Each reader has to produce something only that input would produce.
    assert "PNG" in outputs["identify"] and "3x2" in outputs["identify"], outputs["identify"]
    assert "https://api.example.test/v1/users" in outputs["strings"], outputs["strings"]
    assert "AArch64" in outputs["headers"] or "aarch64" in outputs["headers"], outputs["headers"]
    assert ".rodata" in outputs["sections"], outputs["sections"]
    assert "Java_com_example_app_Main_verify" in outputs["symbols"], outputs["symbols"]
    assert "<add>:" in outputs["disassemble"] or "add" in outputs["disassemble"], \
        outputs["disassemble"]


def test_a_reader_that_cannot_read_the_file_says_so(elf):
    """objdump on an AArch64 object is not a clean file, it is a failed read."""
    document = security_lab.run_reader("disassemble", elf)
    assert document["status"] == "failed"
    assert document["refusal"]["class"] == "runtime_error"
    assert document["exit_code"] != 0


def test_the_run_record_carries_the_image_identity(elf):
    document = security_lab.run_reader("strings", elf)
    assert document.get("image_id", "").startswith("sha256:")


# ------------------------------------------------------------------ the image
def test_the_image_has_no_shell_and_no_package_manager(built_image):
    """The second stage is scratch, so a compromised reader has nothing to run."""
    for binary in ("/bin/sh", "/bin/bash", "/usr/bin/apt", "/usr/bin/curl", "/usr/bin/python3"):
        result = _docker("run", "--rm", "--entrypoint", binary, IMAGE_TAG, "-c", "true")
        assert result.returncode != 0, "%s exists in the image" % binary
        assert "no such file or directory" in (result.stderr or "").lower(), result.stderr


def test_the_image_carries_only_the_four_allow_listed_binaries(built_image):
    """What is in /usr/bin is what the allow-list can reach."""
    import io
    import tarfile

    container = _docker("create", "--entrypoint", "/usr/bin/strings", IMAGE_TAG)
    assert container.returncode == 0, container.stderr
    identifier = container.stdout.strip()
    try:
        exported = subprocess.run(["docker", "export", identifier], capture_output=True)
        assert exported.returncode == 0, exported.stderr
    finally:
        _docker("rm", "-f", identifier)
    with tarfile.open(fileobj=io.BytesIO(exported.stdout)) as archive:
        names = archive.getnames()
    binaries = sorted(name for name in names if name.startswith("usr/bin/"))
    assert binaries == ["usr/bin/identify", "usr/bin/objdump", "usr/bin/readelf",
                        "usr/bin/strings"], binaries
    assert not [name for name in names if name in ("bin/sh", "bin/bash")], names
    assert not [name for name in names if name.startswith(("usr/bin/apt", "usr/bin/curl"))]


def test_the_image_manifest_is_the_one_in_the_repository(built_image, tmp_path):
    """A base bump that changes what the image is made of is a failing build."""
    container = _docker("create", "--entrypoint", "/usr/bin/strings", IMAGE_TAG)
    assert container.returncode == 0, container.stderr
    identifier = container.stdout.strip()
    target = tmp_path / "packages.txt"
    try:
        copied = _docker("cp", "%s:/usr/share/security-lab/packages.txt" % identifier, str(target))
    finally:
        _docker("rm", "-f", identifier)
    assert copied.returncode == 0, copied.stderr
    inside = target.read_text(encoding="utf-8")
    assert os.path.isfile(PACKAGES_FILE), (
        "docker/security-lab/packages.txt is missing. The image carries:\n%s" % inside)
    assert inside == open(PACKAGES_FILE, encoding="utf-8").read(), (
        "the image was built from different package versions than the repository records; "
        "the image carries:\n%s" % inside)


# ------------------------------------------------------- the containment, tripped
def test_a_write_outside_the_mount_fails(probe):
    contained = _probe_run(probe, "write")
    assert "errno=" in contained.stdout, contained.stdout
    assert "Read-only file system" in contained.stdout, contained.stdout
    assert "written" not in contained.stdout, contained.stdout
    control = _probe_run(probe, "write", contained=False)
    assert "written" in control.stdout, (
        "the control could not write either, so the probe proves nothing: %s" % control.stdout)


def test_a_connection_attempt_from_inside_fails(probe):
    contained = _probe_run(probe, "net")
    assert "interface: eth0" not in contained.stdout, contained.stdout
    assert "1.1.1.1: errno=" in contained.stdout, contained.stdout
    assert "Network is unreachable" in contained.stdout, contained.stdout
    control = _probe_run(probe, "net", contained=False)
    assert "interface: eth0" in control.stdout, (
        "the control had no interface either, so the probe proves nothing: %s" % control.stdout)
    assert "Network is unreachable" not in control.stdout, control.stdout


def test_no_capability_survives_and_no_new_privilege_is_gained(probe):
    contained = _probe_run(probe, "caps")
    assert "CapEff:\t0000000000000000" in contained.stdout, contained.stdout
    assert "NoNewPrivs:\t1" in contained.stdout, contained.stdout
    assert "mount: errno=" in contained.stdout, contained.stdout
    control = _probe_run(probe, "caps", contained=False)
    assert "NoNewPrivs:\t0" in control.stdout, control.stdout
    effective = [line for line in control.stdout.splitlines() if line.startswith("CapEff:")]
    assert effective and effective[0].split()[-1] != "0000000000000000", control.stdout


def test_the_memory_limit_is_hit(probe):
    contained = _probe_run(probe, "memory")
    assert contained.returncode != 0 or "allocated" not in contained.stdout, (
        "400 MB was allocated under a 256 MB limit: %s" % contained.stdout)
    control = _probe_run(probe, "memory", contained=False)
    assert "allocated: " in control.stdout, (
        "the control could not allocate either, so the probe proves nothing: %s" % control.stdout)


def test_the_pids_limit_is_hit(probe):
    contained = _probe_run(probe, "pids")
    made = int(contained.stdout.split("forks:")[-1].strip().split()[0])
    assert 0 < made < 64, contained.stdout
    assert "fork refused" in contained.stdout, contained.stdout
    control = _probe_run(probe, "pids", contained=False)
    assert int(control.stdout.split("forks:")[-1].strip().split()[0]) >= 100, control.stdout


def test_a_run_past_the_wall_clock_is_stopped_and_leaves_no_container(elf, monkeypatch):
    """The module's own timeout path, against a real container that never returns.

    The reader table is pointed at the probe for this one test, because the six
    allow-listed readers all finish: what is being checked is the wall clock and
    the kill, not the allow-list.
    """
    probe_path = os.path.join(os.path.dirname(elf), "probe-sleeper")
    compiled = subprocess.run(
        ["gcc", "-static", "-O0", "-o", probe_path, "-x", "c", "-"],
        input=PROBE_SOURCE, capture_output=True, text=True)
    assert compiled.returncode == 0, compiled.stderr
    monkeypatch.setitem(
        security_lab.READERS, "disassemble",
        security_lab.Reader("disassemble", "/target/%s" % security_lab.target_name(probe_path),
                            ("sleep",), "the probe's sleep, for this test only"))
    document = security_lab.run_reader("disassemble", probe_path, timeout=3)
    assert document["status"] == "refused"
    assert document["refusal"]["class"] == "timed_out"
    left = _docker("ps", "-a", "--filter", "name=arsenal-lab-", "--format", "{{.Names}}")
    assert left.stdout.strip() == "", "the container outlived its wall clock: %s" % left.stdout
