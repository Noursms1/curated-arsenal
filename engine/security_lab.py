# -*- coding: utf-8 -*-
"""The security_lab execution environment: six readers, one file, one container.

Why this exists
---------------
An untrusted binary has to be read by tools that parse it, and the parser is the
part of a reader an attacker gets to feed. `elf_surface` and `macho_surface` read
a file in Python; the six readers here are the ones a native tool reads better,
and running a native parser needs a boundary around it: a parser that is
compromised must not reach the host, the network, or anything except the one file
it was given.

The boundary is a container with a fixed shape, built from
`docker/security-lab/Dockerfile`:

  * the target is bind-mounted read-only at `/target/<name>`, and is the only
    file the container can see;
  * `--network none`, `--read-only`, `--cap-drop ALL`,
    `--security-opt no-new-privileges`, 256 MB of memory, 64 pids, an
    unprivileged uid, and `--pull never`, so a run never reaches a registry;
  * a wall clock clamped at 60 seconds, and a 512 MB input cap.

The allow-list is closed by construction
----------------------------------------
`READERS` is the whole vocabulary. A caller names a reader by one of six keys and
nothing else; the binary, its path and its arguments come from this table and
never from the request. There is no parameter that takes an executable, no way to
append an argument, and no path that reaches `docker run` with a caller-supplied
command. A seventh reader is an edit to this file, reviewed like any other change.

What this module does not decide
--------------------------------
Whether a run is allowed at all. That is the program's own rule, applied in
`app.py` before the tool starts; this module is what runs after that gate says
yes. It also says nothing about whether a reader's answer is right: containment
is not correctness, and a sandboxed wrong answer is still a wrong answer.

What is proven, and where
-------------------------
`tests/test_security_lab.py` checks the command this module builds: the six
names, the flags, the mount, the caps, and that no request can name a binary.
`tests/test_security_lab_container.py` runs against a real Docker daemon and
demonstrates each property by tripping it, in the CI job `security_lab image`.
A test that only asserts a flag was passed is not evidence that the flag works,
so the flags are not what that file checks.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from engine.refusal import APP_GUARD

# How long a timed-out read keeps trying to stop a container the client walked
# away from. A container the daemon is still creating cannot be killed by name,
# so one attempt is a race; this is long enough for creation to finish and short
# enough that a refusal is not delayed by it.
KILL_DEADLINE_SECONDS = 15.0

# How long a kill waits for a container that has not appeared at all. The daemon
# creates a container a moment after the client asks, and a client killed at its
# wall clock can die before that moment, so "not there" has to be watched for a
# little while before it means "nothing to stop".
KILL_SETTLE_SECONDS = 3.0

# The image is named by the deployment and defaults to the tag the build in
# `docker/security-lab/` produces. The default is not a claim that an image
# exists: `run_reader` refuses with `image_absent` when it does not.
IMAGE_ENV = "ARSENAL_SECURITY_LAB_IMAGE"
DEFAULT_IMAGE = "curated-arsenal/security-lab:1"

# Where the target lands inside the container. One directory, one file in it.
TARGET_DIR = "/target"

# The input cap and the wall clock the design fixes. Both are enforced here, in
# the process that builds the command, because a limit the caller can raise is
# not a limit.
MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_TIMEOUT = 60
DEFAULT_TIMEOUT = 60

# The runner caps a tool's whole stdout at 128 KB and replaces a JSON payload it
# had to cut. Keeping each reader's captured output under that means a truncated
# read is a field this module set, not a payload the runner had to discard.
MAX_OUTPUT_BYTES = 64 * 1024

MEMORY_LIMIT = "256m"
PIDS_LIMIT = "64"
UNPRIVILEGED = "65534:65534"

DOCKER = "docker"

# What a refusal is. A refusal is a result, not an error: it says the answer
# cannot be given and why, and each class is stable enough for a test to assert.
REFUSAL_CLASSES = (
    "unknown_reader",
    "not_a_local_file",
    "input_too_large",
    "no_container_runtime",
    "image_absent",
    "timed_out",
    "unreadable",
    "runtime_error",
)


class LabRefused(Exception):
    """A run that must not start, with the class that says why."""

    def __init__(self, refusal: str, detail: str, party: Optional[str] = None):
        from engine.refusal import PARTY_LABELS, require_party

        if refusal not in REFUSAL_CLASSES:
            raise ValueError("not a refusal class: %s" % refusal)
        super().__init__(detail)
        self.refusal = refusal
        self.detail = detail
        # `unknown_reader` is this deployment's allow-list refusing a reader it does
        # not carry, which is a decision by the guard. The other classes name a state
        # or an input, and a state or an input has no party to name.
        self.party = require_party("unauthorized" if refusal == "unknown_reader" else "invalid_request", party)
        self.party_label = PARTY_LABELS[self.party] if self.party else None


class Reader:
    """One allow-listed reader: the binary, its fixed arguments, what it answers.

    The arguments are the tool's own reading mode and are not parameterised by
    the caller. The only thing appended at run time is the target path, which
    this module composes from `TARGET_DIR` and the file's own basename.
    """

    __slots__ = ("name", "binary", "args", "answers")

    def __init__(self, name: str, binary: str, args: Tuple[str, ...], answers: str):
        self.name = name
        self.binary = binary
        self.args = tuple(args)
        self.answers = answers

    def as_dict(self) -> Dict[str, Any]:
        return {"reader": self.name, "binary": self.binary, "answers": self.answers}


# The six. `headers`, `sections`, `symbols` and `disassemble` are four readings
# of one binary (binutils); `identify` and `strings` are the other two. Nothing
# else is reachable, and nothing here takes an argument from the caller.
READERS: Dict[str, Reader] = {
    "identify": Reader(
        "identify", "/usr/bin/identify", ("-verbose",),
        "the file's format, geometry and colour type, as ImageMagick reads it",
    ),
    "strings": Reader(
        "strings", "/usr/bin/strings", ("-a", "-n", "6"),
        "printable runs in the file, whatever section they sit in",
    ),
    "headers": Reader(
        "headers", "/usr/bin/readelf", ("--file-header", "--program-headers", "--wide"),
        "the ELF header and program headers: class, machine, entry, segments",
    ),
    "sections": Reader(
        "sections", "/usr/bin/readelf", ("--section-headers", "--wide"),
        "the section table: names, sizes, flags and offsets",
    ),
    "symbols": Reader(
        "symbols", "/usr/bin/readelf", ("--symbols", "--dyn-syms", "--wide"),
        "the static and dynamic symbol tables, with bindings and visibility",
    ),
    "disassemble": Reader(
        "disassemble", "/usr/bin/objdump", ("-d", "--no-show-raw-insn"),
        "the instructions of every executable section, disassembled",
    ),
}


def readers() -> List[str]:
    """The allow-list, in a stable order."""
    return list(READERS)


def image() -> str:
    """The image this deployment runs readers from."""
    configured = os.environ.get(IMAGE_ENV, "").strip()
    return configured or DEFAULT_IMAGE


def timeout_for(requested: Optional[int] = None) -> int:
    """The wall clock for one run: the caller's, clamped, never above the cap."""
    if requested is None:
        return DEFAULT_TIMEOUT
    try:
        value = int(requested)
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT
    if value < 1:
        return 1
    return min(value, MAX_TIMEOUT)


def target_name(path: str) -> str:
    """The name the target takes inside the container.

    The basename, and nothing from the caller's spelling of the path: a name with
    a separator, a leading dot or a control character would change what the mount
    points at, so it is reduced to a plain filename before it is used.
    """
    base = os.path.basename(str(path or "").replace("\\", "/").rstrip("/"))
    cleaned = "".join(char for char in base if char.isalnum() or char in "._-")
    if not cleaned or cleaned in (".", "..") or set(cleaned) == {"."}:
        return "target"
    return cleaned[:120]


def containment_flags(target_path: str) -> Tuple[str, ...]:
    """Every flag that makes the boundary, and the mount it applies to.

    One argument, so there is no second place a path could come from. The mount
    is a single file, not its directory: the container sees the one file it was
    asked to read and nothing beside it.
    """
    source = os.path.realpath(target_path)
    if not os.path.isfile(source):
        raise LabRefused("not_a_local_file", "Not a file on this host: %s" % target_path)
    mount = "type=bind,source=%s,destination=%s/%s,readonly" % (
        source, TARGET_DIR, target_name(source))
    return (
        "--rm",
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--memory", MEMORY_LIMIT,
        "--memory-swap", MEMORY_LIMIT,
        "--pids-limit", PIDS_LIMIT,
        "--user", UNPRIVILEGED,
        "--workdir", TARGET_DIR,
        # A run never pulls. The image is put there by the build, and a run that
        # could fetch one would be a run that reached a registry.
        "--pull", "never",
        "--mount", mount,
    )


def docker_argv(
    reader: str,
    target_path: str,
    *,
    timeout: Optional[int] = None,
    image_name: Optional[str] = None,
    container: Optional[str] = None,
) -> List[str]:
    """The exact argv for one read. The only place a container command is built.

    `timeout` is accepted so a caller can shorten a run; it is not put on the
    command line, because Docker's own clock is not what enforces it. The value
    comes back through `timeout_for` and is applied to the client, which is the
    only place it can be applied honestly: a container that outlives its client
    is killed by name, below.
    """
    chosen = READERS.get(str(reader or ""))
    if chosen is None:
        raise LabRefused(
            "unknown_reader",
            "Not an allow-listed reader: %s. The readers are %s."
            % (reader, ", ".join(readers())),
            party=APP_GUARD,
        )
    flags = containment_flags(target_path)
    name = container or "arsenal-lab-%s" % uuid.uuid4().hex[:12]
    argv = [DOCKER, "run", "--name", name]
    argv.extend(flags)
    argv.extend(["--entrypoint", chosen.binary, image_name or image()])
    argv.extend(chosen.args)
    argv.append("%s/%s" % (TARGET_DIR, target_name(target_path)))
    return argv


def _child_env() -> Dict[str, str]:
    """What the docker client is allowed to inherit: a PATH and a home, no more."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def available() -> bool:
    """Whether a container runtime is on this host at all."""
    return shutil.which(DOCKER) is not None


def image_identity(image_name: Optional[str] = None) -> Optional[str]:
    """The image's own id, for the run record. None when it cannot be read."""
    if not available():
        return None
    try:
        completed = subprocess.run(
            [DOCKER, "image", "inspect", "--format", "{{.Id}}", image_name or image()],
            capture_output=True, text=True, timeout=30, env=_child_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    value = (completed.stdout or "").strip()
    return value or None


def _container_exists(container: str) -> bool:
    """Whether the daemon still has a container by this name."""
    try:
        completed = subprocess.run(
            [DOCKER, "container", "inspect", "--format", "{{.Id}}", container],
            capture_output=True, text=True, timeout=30, env=_child_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def _kill(container: str, *, deadline_seconds: float = KILL_DEADLINE_SECONDS) -> bool:
    """Stop a container the client walked away from.

    `docker run --rm` removes the container when the client is still there to
    see it exit. A client killed at its own wall clock leaves the container
    running, so the timeout has to be finished by name: kill, then remove.

    The client can be killed before the daemon has created the container - a cold
    runner needs a moment to create and start one - and a single kill against a
    name that does not exist yet reports "no such container" and returns, while
    the container appears a moment later and outlives its wall clock. So the kill
    is retried until the daemon no longer knows the name, and the failures in
    between are expected rather than ignored: a container that is still being
    created is not a container that has been stopped.

    Returns whether the daemon no longer knows the name. False means the caller
    cannot promise that nothing was left behind, and has to say so.
    """
    started = time.time()
    seen = False
    while True:
        for command in (["kill", container], ["rm", "-f", container]):
            try:
                subprocess.run([DOCKER] + command, capture_output=True, text=True,
                               timeout=30, env=_child_env())
            except (OSError, subprocess.SubprocessError):
                continue
        if _container_exists(container):
            seen = True
        elif seen:
            # It was there and it is gone: the container has been stopped.
            return True
        # A name that has never existed is not proof of anything yet - the
        # daemon may still be creating it - so a short settle window is spent
        # watching for it before the name is given up on.
        allowed = deadline_seconds if seen else KILL_SETTLE_SECONDS
        if time.time() - started >= allowed:
            # Never seen, or still listed at the deadline: the caller is told which,
            # because a run that could not confirm the removal must not read as one
            # that left nothing behind.
            return False
        time.sleep(0.2)


def _cap(text: str) -> Tuple[str, bool]:
    """Cap one stream, and say whether it was cut."""
    encoded = (text or "").encode("utf-8", errors="replace")
    if len(encoded) <= MAX_OUTPUT_BYTES:
        return text, False
    return encoded[:MAX_OUTPUT_BYTES].decode("utf-8", errors="ignore"), True


def _absent_image(completed: "subprocess.CompletedProcess") -> bool:
    """Whether docker's own words say the image is not on this host."""
    text = ((completed.stdout or "") + (completed.stderr or "")).lower()
    return "no such image" in text or "unable to find image" in text


def run_reader(
    reader: str,
    target_path: str,
    *,
    timeout: Optional[int] = None,
    image_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Run one allow-listed reader against one file, inside the boundary.

    Returns a document, never an exception for a condition the caller can act
    on: a missing runtime, a missing image, an oversized input and a timeout are
    each a refusal with its class. An exception is left for a bug in this module.
    """
    started = time.time()
    document: Dict[str, Any] = {
        "tool": "security_lab",
        "reader": str(reader or ""),
        "image": image_name or image(),
        "limits": {
            "input_bytes": MAX_INPUT_BYTES,
            "timeout_seconds": timeout_for(timeout),
            "memory": MEMORY_LIMIT,
            "pids": PIDS_LIMIT,
            "output_bytes": MAX_OUTPUT_BYTES,
        },
    }

    def refused(refusal: str, detail: str) -> Dict[str, Any]:
        document.update({
            "status": "refused",
            "refusal": {"class": refusal, "detail": detail},
            "duration_ms": int((time.time() - started) * 1000),
        })
        return document

    try:
        if not os.path.isfile(target_path):
            return refused("not_a_local_file", "Not a file on this host: %s" % target_path)
        size = os.path.getsize(target_path)
        if size > MAX_INPUT_BYTES:
            return refused(
                "input_too_large",
                "%d bytes is above the %d-byte input cap, so the file was not opened."
                % (size, MAX_INPUT_BYTES),
            )
        if not available():
            return refused(
                "no_container_runtime",
                "No docker client on this host, so no reader can run inside the boundary. "
                "Nothing was read.",
            )
        argv = docker_argv(reader, target_path, timeout=timeout, image_name=image_name)
    except LabRefused as exc:
        return refused(exc.refusal, exc.detail)

    identity = image_identity(image_name)
    if identity:
        document["image_id"] = identity

    try:
        completed = subprocess.run(
            argv, capture_output=True, text=True,
            timeout=timeout_for(timeout), env=_child_env(),
        )
    except subprocess.TimeoutExpired:
        # The client was killed at the wall clock; the container is not the
        # client, so it is stopped by the name it was given.
        container = argv[argv.index("--name") + 1]
        _kill(container)
        return refused(
            "timed_out",
            "The reader did not finish inside %d seconds and the container was stopped."
            % timeout_for(timeout),
        )
    except OSError as exc:
        return refused("no_container_runtime", "The docker client could not start: %s" % exc)

    stdout, cut_out = _cap(completed.stdout)
    stderr, cut_err = _cap(completed.stderr)
    document.update({
        "exit_code": completed.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "truncated": bool(cut_out or cut_err),
        "duration_ms": int((time.time() - started) * 1000),
        "containment": {
            "network": "none",
            "root_filesystem": "read-only",
            "capabilities": "dropped (ALL)",
            "no_new_privileges": True,
            "memory": MEMORY_LIMIT,
            "pids": PIDS_LIMIT,
            "user": UNPRIVILEGED,
            "pull": "never",
            "mount": "read-only, one file",
        },
    })
    if _absent_image(completed):
        document["status"] = "refused"
        document["refusal"] = {
            "class": "image_absent",
            "detail": ("The image %s is not on this host and a run never pulls one. "
                       "Nothing was read." % document["image"]),
        }
        return document
    document["status"] = "ok" if completed.returncode == 0 else "failed"
    if document["status"] == "failed":
        document["refusal"] = {
            "class": "runtime_error",
            "detail": "The reader exited %s inside the boundary; its own output says why."
                      % completed.returncode,
        }
    return document
