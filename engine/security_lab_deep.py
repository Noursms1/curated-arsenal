# -*- coding: utf-8 -*-
"""The deep execution environment: an Android package, read by the tools a package needs.

Why a second image and not a bigger first one
---------------------------------------------
`engine/security_lab.py` runs six binary readers in a `scratch` image: no shell,
no package manager, no interpreter, four allow-listed binaries, and a manifest a
test compares against the repository. Those properties are proven by tripping
them in CI, and they are true because there is nothing in the image to run.

A DEX analyser, a decompiler and a resource decoder cannot live under those
properties. androguard is a Python package, jadx and apktool are JVM programs,
and both bring a runtime: `python3` and `java` are interpreters that execute
arbitrary input, which is a different risk from a binary that reads bytes. So the
deep image keeps its own boundary, its own caps and its own probes, and the
first image's claims stay exactly as strong as they were.

The allow-list is derived from questions, not from tools
--------------------------------------------------------
A package has to answer four questions, and each one is answered by a reader
here or named as absent:

  components   what is exported, and what guards it  -> dex_surface, manifest
  config       what the resources and config say     -> manifest
  behaviour    what the code does with what it gets  -> decompile, dex_surface
  signing      what the certificate and signing say   -> dex_surface (carries),
                                                         signature_verify (absent)

`ABSENT` is the other half of the allow-list. A question this image cannot
answer is refused with `tool_absent` and the tool that would answer it, by name,
because a report that is short because a tool was missing reads exactly like a
report that is short because there was nothing to find.

What the boundary is
--------------------
  * the package is bind-mounted read-only at `/target/<name>` and is the only
    file the container can read;
  * `/out` is the one writable path: a tmpfs, 512 MB, `noexec`, `nosuid`,
    `nodev`, so a decompiler can write a tree and nothing it writes can be run;
  * `--network none`, `--read-only`, `--cap-drop ALL`,
    `--security-opt no-new-privileges`, 4 GB of memory, 512 pids, an
    unprivileged uid, `--pull never`;
  * a wall clock per reader, clamped at 900 seconds, and a 512 MB input cap.

The caps are sized from measurement, not from taste: androguard parses the 7 DEX
of a 66 MB package in ~17 s at ~890 MB peak, and jadx decompiled ~27% of that
package's 15,848 classes in 100 s at ~1.5 GB peak, so 256 MB and 60 s - the
first image's numbers - would have refused every deep read as `timed_out` or
`runtime_error` and the refusal would have looked like a finding about the file.

Nothing the tools write leaves the container
--------------------------------------------
The wrappers in the image compute counts, digests and evidence lines and print a
JSON summary; the decompiled tree stays in the tmpfs and dies with the container.
A 65 MB tree of attacker-controlled source is not something a host should hold,
and a summary that names what it left out is more useful than a dump.

What this module does not decide
--------------------------------
Whether a run is allowed at all. That is the program's own rule, applied in
`app.py` before the tool starts, and the class filter after it. This module is
what runs once the gate says yes, and containment says nothing about whether a
reader's answer is right.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

# The one implementation of "stop it and know that it stopped": the wall-clock kill
# was fixed once, in the first image's module, and a second copy here would be a
# second chance to get the creation race wrong.
from engine.security_lab import _kill as _stop_by_name

IMAGE_ENV = "ARSENAL_SECURITY_LAB_DEEP_IMAGE"
DEFAULT_IMAGE = "curated-arsenal/security-lab-deep:1"

# Where the package lands inside the container, and the one writable path.
TARGET_DIR = "/target"
OUT_DIR = "/out"
OUT_LIMIT = "512m"

# The input cap is the first image's, because the input is the same input.
MAX_INPUT_BYTES = 512 * 1024 * 1024

# The wall clock is per reader and clamped here, in the process that builds the
# command, because a limit the caller can raise is not a limit.
MAX_TIMEOUT = 900
DEFAULT_TIMEOUT = 300

# Sized for jadx on a 66 MB package, measured: see the module docstring.
MEMORY_LIMIT = "4g"
PIDS_LIMIT = "512"
UNPRIVILEGED = "65534:65534"

# The runner caps a tool's whole stdout at 128 KB. Staying under it means a
# summary is a summary the runner never has to cut.
MAX_OUTPUT_BYTES = 64 * 1024

DOCKER = "docker"

REFUSAL_CLASSES = (
    "unknown_reader",
    "tool_absent",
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

    def __init__(self, refusal: str, detail: str):
        if refusal not in REFUSAL_CLASSES:
            raise ValueError("not a refusal class: %s" % refusal)
        super().__init__(detail)
        self.refusal = refusal
        self.detail = detail


class Reader:
    """One allow-listed reader: the entrypoint, its fixed arguments, what it answers.

    The entrypoint is a path inside the image and the arguments are fixed here.
    The only thing appended at run time is the target path, composed from
    `TARGET_DIR` and the file's own basename.
    """

    __slots__ = ("name", "entrypoint", "args", "answers", "question", "timeout")

    def __init__(self, name: str, entrypoint: str, args: Tuple[str, ...],
                 answers: str, question: str, timeout: int):
        self.name = name
        self.entrypoint = entrypoint
        self.args = tuple(args)
        self.answers = answers
        self.question = question
        self.timeout = timeout

    def as_dict(self) -> Dict[str, Any]:
        return {"reader": self.name, "entrypoint": self.entrypoint,
                "answers": self.answers, "question": self.question,
                "timeout_seconds": self.timeout}


# The three readers. Each one is a wrapper in the image that takes exactly one
# argument - the target - and prints a JSON summary; none of them takes an
# argument from the caller.
READERS: Dict[str, Reader] = {
    "dex_surface": Reader(
        "dex_surface", "/opt/security-lab-deep/dex_surface.py", (),
        "the manifest as Android reads it: every component, whether it is exported, "
        "the permission that guards it and the intent filters it answers; the DEX "
        "tables (classes, methods, strings) and the credential-shaped literals with "
        "the class that owns them; and the certificate the package carries",
        "components, behaviour, signing (carried, not verified)",
        300,
    ),
    "manifest": Reader(
        "manifest", "/opt/security-lab-deep/manifest.sh", (),
        "the package decoded by apktool: the manifest as XML, the resource table, "
        "and the config files a hunt reads - the network security config, the "
        "backup rules, the file-provider paths",
        "components, config",
        300,
    ),
    "decompile": Reader(
        "decompile", "/opt/security-lab-deep/decompile.sh", (),
        "the package decompiled by jadx, summarised: what the code does with what it "
        "receives - URLs, WebView configuration, JavaScript bridges, intent extras "
        "read, crypto calls, hardcoded endpoints - each with the class it sits in",
        "behaviour",
        900,
    ),
}

# The questions a package has to answer, and the readers that answer them. This
# is the table a gap is read against: a question with no reader is a question
# the report must say it could not answer.
QUESTIONS: Dict[str, Tuple[str, ...]] = {
    "components": ("dex_surface", "manifest"),
    "config": ("manifest",),
    "behaviour": ("decompile", "dex_surface"),
    "signing": ("dex_surface",),
}

# What the image does not have, what question it would answer, and why it is not
# there. A name in this table is refused with `tool_absent` and this text, so the
# gap is loud in the report instead of looking like an empty result.
ABSENT: Dict[str, Dict[str, str]] = {
    "signature_verify": {
        "question": "signing",
        "tool": "apksigner (Android build-tools)",
        "why": "it verifies the signature over the archive and says which schemes "
               "(v1/v2/v3/v4) are present and whether they validate. dex_surface "
               "reads the certificate the package carries; a certificate that is "
               "present is not a signature that verifies, and this image does not "
               "make that claim. apksigner needs the Android SDK build-tools and "
               "their licence, which is a download this image does not take.",
    },
    "resources_resolved": {
        "question": "config",
        "tool": "aapt2 (Android build-tools)",
        "why": "it resolves a resource reference to the value the device would see - "
               "the label, the icon, an inherited theme, a string a manifest points "
               "at. apktool decodes the table and leaves references unresolved, so "
               "the manifest reader reports what the XML says, not what it resolves to.",
    },
    "native_surface": {
        "question": "behaviour",
        "tool": "the security_lab image's readelf/objdump/strings, pointed at "
                "lib/*.so extracted from the package",
        "why": "jadx and androguard read the Java half. Keys and endpoints in the "
               "native libraries are a separate read, and this image does not "
               "extract archive members to feed the other image's readers. Run the "
               "package through security_lab after extracting the library.",
    },
    "intent_taint": {
        "question": "behaviour",
        "tool": "a dataflow engine over DEX (not in this image)",
        "why": "it answers whether an exported component passes an attacker-controlled "
               "extra into a sink. dex_surface says which components are exported and "
               "what guards them; exported is reachable, reachable is not exploitable, "
               "and the difference needs the flow.",
    },
    "secrets_scan": {
        "question": "behaviour",
        "tool": "yara rules over every archive member (not in this image)",
        "why": "dex_surface scans the DEX string pools. Assets, resources and native "
               "libraries are not scanned here, so a secret that lives outside a DEX "
               "is not in the report and the report says so.",
    },
}


def readers() -> List[str]:
    """The allow-list, in a stable order."""
    return list(READERS)


def absent_readers() -> List[str]:
    """The names that are refused by name rather than absent."""
    return list(ABSENT)


def questions() -> Dict[str, Dict[str, Any]]:
    """Every question, the readers that answer it, and the tools that are missing."""
    table: Dict[str, Dict[str, Any]] = {}
    for question, answered_by in QUESTIONS.items():
        missing = sorted(name for name, row in ABSENT.items()
                         if row.get("question") == question)
        table[question] = {"readers": list(answered_by), "absent": missing}
    return table


def image() -> str:
    configured = os.environ.get(IMAGE_ENV, "").strip()
    return configured or DEFAULT_IMAGE


def timeout_for(reader: str, requested: Optional[int] = None) -> int:
    """The wall clock for one run: the reader's own, the caller's if shorter."""
    chosen = READERS.get(str(reader or ""))
    design = chosen.timeout if chosen else DEFAULT_TIMEOUT
    if requested is None:
        return min(design, MAX_TIMEOUT)
    try:
        value = int(requested)
    except (TypeError, ValueError):
        return min(design, MAX_TIMEOUT)
    if value < 1:
        return 1
    return min(value, design, MAX_TIMEOUT)


def target_name(path: str) -> str:
    """The name the target takes inside the container: a plain filename, nothing else."""
    base = os.path.basename(str(path or "").replace("\\", "/").rstrip("/"))
    cleaned = "".join(char for char in base if char.isalnum() or char in "._-")
    # A leading dot or dash is a name a shell or a path resolver reads differently
    # from a filename, so it is dropped rather than trusted to be inert.
    cleaned = cleaned.lstrip(".-")
    if not cleaned or set(cleaned) == {"."}:
        return "target.apk"
    return cleaned[:120]


def containment_flags(target_path: str) -> Tuple[str, ...]:
    """Every flag that makes the boundary, and the two mounts it applies to.

    The package is one file, read-only. `/out` is the one writable path and it is
    a tmpfs: in memory, bounded, and mounted `noexec` so a decompiler's output
    cannot become a program. It is not a host directory, so nothing the tools
    write reaches this filesystem.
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
        "--pull", "never",
        "--tmpfs", "%s:rw,size=%s,noexec,nosuid,nodev,mode=1777" % (OUT_DIR, OUT_LIMIT),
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
    """The exact argv for one read. The only place a container command is built."""
    chosen = READERS.get(str(reader or ""))
    if chosen is None:
        if str(reader or "") in ABSENT:
            row = ABSENT[str(reader)]
            raise LabRefused(
                "tool_absent",
                "%s is not in this image: %s. It answers the '%s' question, and this "
                "image cannot answer that question, so the report says so instead of "
                "reporting nothing." % (row["tool"], row["why"], row["question"]),
            )
        raise LabRefused(
            "unknown_reader",
            "Not an allow-listed reader: %s. The readers are %s; the names this image "
            "knows are absent are %s."
            % (reader, ", ".join(readers()), ", ".join(absent_readers())),
        )
    flags = containment_flags(target_path)
    name = container or "arsenal-deep-%s" % uuid.uuid4().hex[:12]
    argv = [DOCKER, "run", "--name", name]
    argv.extend(flags)
    argv.extend(["--entrypoint", chosen.entrypoint, image_name or image()])
    argv.extend(chosen.args)
    argv.append("%s/%s" % (TARGET_DIR, target_name(target_path)))
    return argv


def _child_env() -> Dict[str, str]:
    """What the docker client inherits: a PATH and a home, no more."""
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def available() -> bool:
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


def _kill(container: str) -> bool:
    """Stop a container the client walked away from, and say whether it is gone.

    The race this closes is not specific to this image: a client killed at its wall
    clock can be answered "no such container" before the daemon has created the
    container, which then appears and outlives the run. `engine/security_lab.py`
    already closes it by retrying until the daemon no longer knows the name, with a
    settle window for a name that has never appeared. This module calls that
    implementation rather than keeping a second copy of it, so the two images cannot
    drift apart on the one thing the containment test checks.
    """
    return _stop_by_name(container)


def _cap(text: str) -> Tuple[str, bool]:
    encoded = (text or "").encode("utf-8", errors="replace")
    if len(encoded) <= MAX_OUTPUT_BYTES:
        return text, False
    return encoded[:MAX_OUTPUT_BYTES].decode("utf-8", errors="ignore"), True


def _absent_image(completed: "subprocess.CompletedProcess") -> bool:
    text = ((completed.stdout or "") + (completed.stderr or "")).lower()
    return "no such image" in text or "unable to find image" in text


def run_reader(
    reader: str,
    target_path: str,
    *,
    timeout: Optional[int] = None,
    image_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Run one allow-listed reader against one package, inside the boundary.

    Returns a document, never an exception for a condition the caller can act on.
    """
    started = time.time()
    document: Dict[str, Any] = {
        "tool": "security_lab_deep",
        "reader": str(reader or ""),
        "image": image_name or image(),
        "limits": {
            "input_bytes": MAX_INPUT_BYTES,
            "timeout_seconds": timeout_for(reader, timeout),
            "memory": MEMORY_LIMIT,
            "pids": PIDS_LIMIT,
            "output_bytes": MAX_OUTPUT_BYTES,
            "output_area": "%s (tmpfs, %s, noexec)" % (OUT_DIR, OUT_LIMIT),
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
                "No docker client on this host, so no reader can run inside the "
                "boundary. Nothing was read.",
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
            timeout=timeout_for(reader, timeout), env=_child_env(),
        )
    except subprocess.TimeoutExpired:
        container = argv[argv.index("--name") + 1]
        stopped = _kill(container)
        detail = ("The reader did not finish inside %d seconds and the container was "
                  "stopped." % timeout_for(reader, timeout))
        if not stopped:
            # Said rather than swallowed: a run that could not confirm the removal
            # must not read as one that left nothing behind.
            detail += (" Docker still listed %s after the stop was requested, so this "
                       "run does not promise that nothing was left behind." % container)
        return refused("timed_out", detail)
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
            "output_area": "tmpfs, %s, noexec" % OUT_LIMIT,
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


def summary_of(document: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The JSON a reader printed, or None when it printed something else.

    A reader that failed to produce a summary has not answered anything, and the
    caller must say that rather than read an empty dict as a clean package.
    """
    if document.get("status") != "ok":
        return None
    text = (document.get("stdout") or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None
