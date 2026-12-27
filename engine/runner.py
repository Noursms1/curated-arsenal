# -*- coding: utf-8 -*-
"""The only place a tool subprocess is started.

Hardening applied to every run:

  * the script must live inside data/scripts (no traversal from the registry)
  * argv is validated: at most 32 tokens, 512 chars each, no control
    characters, and any path-like token must resolve inside the sandbox
    working directory
  * no shell, ever: argv is passed as a list
  * a minimal environment, so the server's secrets (including the API key)
    never reach a child process
  * cwd is a private sandbox directory, so a tool that writes files does not
    touch the repository
  * the header bootstrap a child imports is written into a directory of its
    own for that run, so no other run can replace it or catch it half-written
  * a wall-clock timeout and capped output

Not provided: CPU/memory cgroups, filesystem namespaces, egress control. A
tool that decides to reach the network still can; the scope allowlist is what
decides which targets are worth reaching. See docs/SECURITY.md.
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import datetime
import time
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 300
MAX_ARGS = 32
MAX_ARG_LENGTH = 512
# How much of a tool's stdout and stderr is kept. The default fits the report a
# real package produces: a 118 MB Android build prints about 13 MB of JSON,
# because every member is hashed and every class and string is counted. At 128 KiB
# that report was cut, and a cut report is refused by the verdict rather than
# read as a partial result - so the cap made the package path refuse the packages
# it exists for. A deployment sets its own with ARSENAL_TOOL_OUTPUT_BYTES.
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
OUTPUT_ENV = "ARSENAL_TOOL_OUTPUT_BYTES"
TIMEOUT_ENV = "ARSENAL_TOOL_TIMEOUT"
WORK_DIR_ENV = "ARSENAL_WORK_DIR"

# A tool that sends a callback reports what it sent and stops there: it holds
# the host and nothing else, no store and no key, so it cannot say whether
# anything came back. The engine asks, once, and only for a run that said it
# sent something.
CALLBACK_POLL_ATTEMPTS = 2
CALLBACK_POLL_DELAY = 1.5

_MISSING_MODULE_RE = re.compile(
    r"ModuleNotFoundError: No module named '([^']+)'|ImportError: No module named '?([\w.]+)'?"
)


class ArgError(Exception):
    """argv that must not be passed to a tool."""


def timeout_seconds() -> int:
    raw = os.environ.get(TIMEOUT_ENV, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT
    if value < 1:
        return DEFAULT_TIMEOUT
    return min(value, MAX_TIMEOUT)


def work_dir() -> str:
    """Sandbox directory tools run in. Created on demand."""
    configured = os.environ.get(WORK_DIR_ENV, "").strip()
    path = configured or os.path.join(tempfile.gettempdir(), "arsenal-work")
    os.makedirs(path, exist_ok=True)
    return path


# A drive letter with or without a separator ("C:\x", "C:x") and a UNC share
# in either slash direction ("\\server\share", "//server/share").
WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:")


def _looks_like_path(token: str) -> bool:
    """Whether an argument is a path the sandbox check has to look at.

    Windows spellings count: a drive letter, and a UNC share. Without them a
    "C:\\Users\\..." argument skipped the check on the one platform where it is
    written that way.
    """
    if token.startswith("~"):
        return True
    if os.path.isabs(token):
        return True
    if token.startswith("./") or token.startswith("../"):
        return True
    if WINDOWS_PATH_RE.match(token):
        return True
    if token.startswith("\\\\") or token.startswith("//"):
        return True
    return False


def _check_path_token(token: str, sandbox: str) -> None:
    candidate = token
    if "=" in token:
        candidate = token.split("=", 1)[1]
    if not candidate:
        return
    resolved = os.path.realpath(os.path.join(sandbox, candidate))
    sandbox_real = os.path.realpath(sandbox)
    try:
        inside = os.path.commonpath([resolved, sandbox_real]) == sandbox_real
    except ValueError:
        # Windows: the two paths are on different drives, so they have no
        # common prefix and commonpath raises instead of answering. A path on
        # another drive is outside the sandbox, which is a refusal, not a crash.
        inside = False
    if not inside:
        raise ArgError(
            "Path arguments must stay inside the tool sandbox directory."
        )


def _iso(when: float) -> str:
    """A wall-clock instant the durable record can be read against."""
    return datetime.datetime.fromtimestamp(when, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def validate_argv(args: Optional[Sequence[str]], sandbox: Optional[str] = None) -> List[str]:
    """Validate and normalise the argv passed to a tool."""
    if args is None:
        return []
    if isinstance(args, str):
        args = args.split()
    if not isinstance(args, (list, tuple)):
        raise ArgError("args must be a list of strings or a string")
    if len(args) > MAX_ARGS:
        raise ArgError("Too many arguments: %d (max %d)." % (len(args), MAX_ARGS))
    sandbox = sandbox or work_dir()
    cleaned: List[str] = []
    for raw in args:
        if not isinstance(raw, str):
            raise ArgError("Every argument must be a string.")
        token = raw.strip()
        if not token:
            continue
        if len(token) > MAX_ARG_LENGTH:
            raise ArgError("An argument is longer than %d characters." % MAX_ARG_LENGTH)
        if any(ord(char) < 32 or ord(char) == 127 for char in token):
            raise ArgError("Arguments may not contain control characters.")
        if _looks_like_path(token) or ("=" in token and _looks_like_path(token.split("=", 1)[1])):
            _check_path_token(token, sandbox)
        cleaned.append(token)
    return cleaned


def interpreter_path() -> str:
    """The directories this interpreter imports from, for the child's PYTHONPATH.

    A scrubbed environment is the point: no API key, no server variables. But
    scrubbing the environment also hides where this interpreter's packages
    live, and a host that installs a function's dependencies outside the
    interpreter's own site-packages (a platform install directory, user site,
    the bundle root) puts that directory on sys.path instead. The child then
    cannot import a package the parent imports fine, and every tool that needs
    one fails with ModuleNotFoundError. Passing the paths, never the
    environment, keeps secrets out and makes the installed packages visible.
    """
    entries: List[str] = []
    for entry in sys.path:
        if not entry:
            continue
        try:
            path = os.path.abspath(entry)
        except (OSError, ValueError):  # pragma: no cover - a malformed path entry
            continue
        if path in entries or not os.path.isdir(path):
            continue
        entries.append(path)
    return os.pathsep.join(entries)


# A child interpreter on Windows cannot start, or cannot open a socket, without
# the platform variables below. Names only: the values come from the parent, and
# none of these carries a secret. Everything not listed is still dropped.
WINDOWS_PLATFORM_ENV = (
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "USERNAME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
)


def _is_windows() -> bool:
    """Read through a function so a test can exercise the Windows branch."""
    return os.name == "nt"


def _child_path(windows: bool) -> str:
    """The PATH a child gets: the platform's own on Windows, a fixed one elsewhere.

    The POSIX string is useless to a Windows interpreter looking for python and
    its DLLs. The parent's PATH is used there instead, and PATH is not a secret;
    every other server variable is still dropped.
    """
    if not windows:
        return "/usr/local/bin:/usr/bin:/bin"
    inherited = os.environ.get("PATH", "")
    if inherited:
        return inherited
    root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or "C:\\Windows"
    return os.pathsep.join(
        [os.path.join(root, "System32"), root, os.path.join(root, "System32", "Wbem")]
    )


def build_env(sandbox: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """A minimal environment. Nothing from the server's env is inherited.

    The scrubbing is the point, and it is the same on every platform: only the
    names below survive. On Windows that set has to include the platform
    variables a child interpreter needs to start at all, which is why they are
    copied by name rather than the whole environment being passed through.
    """
    windows = _is_windows()
    env = {
        "PATH": _child_path(windows),
        "HOME": sandbox,
        "TMPDIR": sandbox,
        "TEMP": sandbox,
        "TMP": sandbox,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
        "PYTHONPATH": interpreter_path(),
    }
    if windows:
        for name in WINDOWS_PLATFORM_ENV:
            value = os.environ.get(name)
            if value:
                env[name] = value
    if extra:
        extra = dict(extra)
        # The bootstrap (sitecustomize in the sandbox, then the engine dir) has
        # to come first, so it is prepended rather than overwriting the path.
        bootstrap = extra.pop("PYTHONPATH", "")
        if bootstrap:
            env["PYTHONPATH"] = os.pathsep.join(
                [part for part in (bootstrap, env["PYTHONPATH"]) if part]
            )
        env.update(extra)
    return env


GUARD_LOG_NAME = "guard-log.json"


def _guard_connections(path: str) -> Optional[int]:
    """How many connections the child's guard judged, or None when it wrote no log.

    None is not zero: a child that wrote no log is a fact the record states, and reading it
    as "no connections" would turn a missing count into a passing one.
    """
    entries = _guard_entries(path)
    return None if entries is None else len(entries)


def _guard_entries(path: str) -> Optional[List[Dict[str, Any]]]:
    """The child's own record of every connection it judged, or None when it wrote none.

    The entries are returned, not only their count, because the verdict and the cause of
    each are the guard's measurements: a run that asked the tool, or the sample writer,
    whether its connection was refused would be reading the party under test.
    """
    from . import net_guard

    return net_guard.read_connections(path)


def prepare_header_bootstrap(
    sandbox: str,
    handle: Optional[str],
    engine_dir: Optional[str] = None,
    program_headers: Optional[Dict[str, str]] = None,
    scope_hosts: Optional[Sequence[str]] = None,
    expected_hosts: Optional[Sequence[str]] = None,
    scope_list: Optional[str] = None,
) -> Dict[str, str]:
    """Make the child add the headers this run must send, before it runs.

    Writes a sitecustomize.py into the sandbox, which Python imports at start
    up, and puts the engine directory on the child's PYTHONPATH so the bootstrap
    can import the patch. Returns the extra environment for the run; empty when
    neither a HackerOne handle nor a program's headers are configured, in which
    case nothing is written and nothing is sent.

    Two kinds of header can be installed: the HackerOne handle, and the set a
    program's rules of engagement require (engine.program_headers). With only a
    handle the bootstrap is the one this app has always written, byte for byte;
    with program headers the bootstrap installs those and the handle too.
    """
    from . import hackerone_header, net_guard, program_headers as headers_module

    wanted = dict(program_headers or {})
    scoped = scope_hosts is not None
    if not handle and not wanted and not scoped:
        return {}
    engine_dir = engine_dir or os.path.dirname(os.path.abspath(__file__))
    sandbox = sandbox or ""
    if wanted or scoped:
        bootstrap = os.path.join(sandbox, headers_module.SITECUSTOMIZE_NAME)
        with open(bootstrap, "w", encoding="utf-8") as stream:
            stream.write(headers_module.SITECUSTOMIZE_SOURCE)
        env = {"PYTHONPATH": os.pathsep.join([sandbox, engine_dir])}
        if wanted:
            env[headers_module.HEADERS_ENV] = json.dumps(wanted, sort_keys=True)
        if scoped:
            # Always present when a run is scoped, even when the list is empty:
            # an absent list must never read as "no limit".
            env[net_guard.SCOPE_ENV] = json.dumps(
                [str(item) for item in (scope_hosts or [])], sort_keys=True)
            # Which list this is, in the words a refusal needs: the child's guard
            # cannot know whether it holds the program's scope or the run's target.
            env[net_guard.LIST_ENV] = net_guard.list_name(scope_list)
            if expected_hosts is not None:
                # The hosts the plan declares its fixtures reach. The child uses them to
                # name a refusal, never to allow one.
                env[net_guard.EXPECTED_ENV] = json.dumps(
                    [str(item) for item in (expected_hosts or [])], sort_keys=True)
            # The child writes the connections it judged here, on exit. The run reads it
            # before this directory is removed, so the count comes from the process that
            # made the decisions.
            env[net_guard.LOG_ENV] = os.path.join(sandbox, GUARD_LOG_NAME)
        if handle:
            env[hackerone_header.HANDLE_ENV] = handle
        return env
    bootstrap = os.path.join(sandbox, hackerone_header.SITECUSTOMIZE_NAME)
    with open(bootstrap, "w", encoding="utf-8") as stream:
        stream.write(hackerone_header.SITECUSTOMIZE_SOURCE)
    # The sandbox comes first so Python finds the sitecustomize written above;
    # the engine directory follows so the bootstrap can import the patch.
    return {
        hackerone_header.HANDLE_ENV: handle,
        "PYTHONPATH": os.pathsep.join([sandbox, engine_dir]),
    }


def max_output_bytes() -> int:
    """How much of one tool's output this deployment keeps.

    Read per call rather than at import, so a deployment states the number once
    and every run in that process uses it. A report cut at this cap is not a
    result: `_truncate` replaces a JSON payload with an object that says it was
    cut, and the verdict refuses it. That is why the default has to fit the
    report a real package produces, and why the number is a deployment value
    rather than a constant.
    """
    raw = os.environ.get(OUTPUT_ENV, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return MAX_OUTPUT_BYTES
    return value if value > 0 else MAX_OUTPUT_BYTES


def _truncate(text: str) -> tuple:
    """Cap a tool's output without turning it into a payload that reads as clean.

    A byte cut in the middle of a JSON object leaves text that parses to
    nothing, and a payload that parses to nothing reaches the findings adapter
    as no findings: a tool that dumped everything it saw then reads as a tool
    that found nothing. So a JSON payload is replaced, whole, by an object that
    says it was cut, how much there was and how much was kept. Prose keeps its
    cut and gains a marker that states both numbers.
    """
    limit = max_output_bytes()
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text, False
    clipped = encoded[:limit].decode("utf-8", errors="ignore")
    if text.lstrip()[:1] in ("{", "["):
        payload = {
            "status": "not_checked",
            "truncated": True,
            "error": ("The tool printed %d bytes and the runner keeps %d, so the output was "
                      "cut. Nothing it printed is a complete result."
                      % (len(encoded), limit)),
            "bytes_printed": len(encoded),
            "bytes_kept": len(clipped.encode("utf-8")),
            "lines_printed": text.count("\n") + 1,
            "partial_output": clipped,
        }
        return json.dumps(payload, ensure_ascii=False), True
    return (clipped + "\n[output truncated: %d of %d bytes kept]"
            % (limit, len(encoded))), True


def _redact(text: str, script_path: Optional[str]) -> str:
    """Keep server paths out of what a caller sees."""
    for secret in {os.path.dirname(script_path or ""), os.getcwd()}:
        if secret and secret != "/":
            text = text.replace(secret, "<server>")
    return text


def _tool_name(script_path: Optional[str]) -> str:
    return os.path.basename(script_path or "").rsplit(".py", 1)[0] or "tool"


def missing_dependency(stderr: str) -> Optional[str]:
    match = _MISSING_MODULE_RE.search(stderr or "")
    if not match:
        return None
    return (match.group(1) or match.group(2) or "").strip() or None


def _json_document(text: str) -> Optional[Any]:
    """The JSON document a tool printed, if it printed one."""
    body = (text or "").strip()
    if not body:
        return None
    try:
        return json.loads(body)
    except ValueError:
        pass
    start, end = body.find("{"), body.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(body[start : end + 1])
        except ValueError:
            return None
    return None


def callback_block(stdout: str) -> Optional[Dict[str, Any]]:
    """The callback the tool said it sent, in the contract's own words.

    A tool that reports ``callback: {host, payloads, sent}`` is saying what it
    did, not what happened. Anything else in the output is left alone.
    """
    document = _json_document(stdout)
    if not isinstance(document, dict):
        return None
    block = document.get("callback")
    if not isinstance(block, dict):
        return None
    host = str(block.get("host") or "").strip()
    if not host:
        return None
    payloads = [str(item)[:500] for item in (block.get("payloads") or [])][:20]
    return {
        "host": host,
        "payloads": payloads,
        "sent": bool(block.get("sent", True)),
        # What the tool was looking for. The engine records a proven callback as
        # this kind, and as a generic one when the tool named nothing it knows:
        # a callback that came back is not by itself an SSRF.
        "kind": str(block.get("kind") or "").strip().lower()[:40],
    }


def prove_callback(
    block: Dict[str, Any],
    *,
    attempts: Optional[int] = None,
    delay: Optional[float] = None,
) -> Dict[str, Any]:
    """Ask the callback service whether that host was reached.

    Three outcomes, kept apart: the interaction came back, the service answered
    and nothing came back, and the service could not be asked. The last one is
    not a clean negative and does not read like one.
    """
    from engine import oast

    proven = dict(block)
    label = str(block.get("host") or "").split(".", 1)[0].lower()
    try:
        found = oast.poll(
            attempts=attempts if attempts is not None else CALLBACK_POLL_ATTEMPTS,
            delay=delay if delay is not None else CALLBACK_POLL_DELAY,
        )
    except oast.OastError as exc:
        proven.update(
            proven=False,
            reason="callback_service_unavailable",
            message=str(exc)[:300],
            interactions=[],
        )
        return proven
    matched = [
        item
        for item in found
        if label
        and label
        in " ".join(
            str(item.get(key) or "").lower() for key in ("unique_id", "full_id", "host")
        )
    ]
    if matched:
        # An HTTP interaction names the path we sent; a DNS one only names the
        # host. When both arrived, the HTTP record is the one that reads as
        # evidence, so it goes first.
        matched.sort(key=lambda item: 0 if str(item.get("protocol")) == "http" else 1)
        proven.update(proven=True, interactions=matched[:5], interaction=matched[0])
        return proven
    proven.update(
        proven=False,
        reason="no_interaction" if found else "nothing_came_back",
        interactions=[],
    )
    return proven


def _run_declaring(command: List[str], env: Dict[str, str], sandbox: str,
                   stdin_data: Optional[str], limit: int,
                   declarations: Any) -> "subprocess.CompletedProcess":
    """Run a child that may ask questions: one JSON line each way, pipes kept open.

    The child's job is the first line on stdin. After it, every line the child
    writes on stdout is either a declaration - which this function answers on the
    child's stdin - or output, which is kept and returned exactly as a captured
    stdout would be. The last line the child writes is its report.

    The deadline covers the whole run, answers included, so a child that asks
    forever is stopped like any other run over its time: the child is killed and
    TimeoutExpired is raised, which the caller already knows how to report.
    """
    if stdin_data is None:
        raise ValueError("a declaring run needs the job on stdin")

    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=sandbox,
        env=env,
        encoding="utf-8",
        errors="replace",
    )
    lines: "queue.Queue" = queue.Queue()
    errors: List[str] = []

    def read_stdout() -> None:
        try:
            for line in process.stdout:  # type: ignore[union-attr]
                lines.put(line)
        finally:
            lines.put(None)

    def read_stderr() -> None:
        try:
            for line in process.stderr:  # type: ignore[union-attr]
                errors.append(line)
        except (OSError, ValueError):  # pragma: no cover - the pipe closing is not a failure
            pass

    readers = [threading.Thread(target=read_stdout, daemon=True),
               threading.Thread(target=read_stderr, daemon=True)]
    for reader in readers:
        reader.start()

    deadline = time.monotonic() + limit
    kept: List[str] = []
    timed_out = False
    try:
        job = str(stdin_data).strip("\n")
        process.stdin.write(job + "\n")  # type: ignore[union-attr]
        process.stdin.flush()  # type: ignore[union-attr]
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                line = lines.get(timeout=remaining)
            except queue.Empty:
                timed_out = True
                break
            if line is None:
                break
            answer = declarations.handle(line)
            if answer is None:
                kept.append(line)
                continue
            try:
                process.stdin.write(answer)  # type: ignore[union-attr]
                process.stdin.flush()  # type: ignore[union-attr]
            except (BrokenPipeError, OSError, ValueError):
                # The child closed its end: the answer reached nobody, and the
                # declaration is recorded as answered because it was decided.
                break
    finally:
        if timed_out:
            process.kill()
        try:
            process.stdin.close()  # type: ignore[union-attr]
        except (BrokenPipeError, OSError, ValueError):
            pass
        try:
            process.wait(timeout=max(1, int(deadline - time.monotonic()) + 1))
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        for reader in readers:
            reader.join(timeout=5)
        if timed_out:
            raise subprocess.TimeoutExpired(command, limit)
    return subprocess.CompletedProcess(
        args=command,
        returncode=process.returncode,
        stdout="".join(kept),
        stderr="".join(errors),
    )


def run_tool(
    script_path: Optional[str] = None,
    args: Optional[Sequence[str]] = None,
    *,
    module: Optional[str] = None,
    timeout: Optional[int] = None,
    extra_env: Optional[Dict[str, str]] = None,
    stdin_data: Optional[str] = None,
    hackerone_handle: Optional[str] = None,
    program_headers: Optional[Dict[str, str]] = None,
    scope_hosts: Optional[Sequence[str]] = None,
    expected_hosts: Optional[Sequence[str]] = None,
    scope_list_name: Optional[str] = None,
    declarations: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run one tool and return a structured result. Never raises for tool failure.

    `scope_hosts` is the list of hosts this run may reach. Passing it installs the
    scope guard in the child (engine.net_guard). An empty list is not the same as
    passing nothing: it refuses every connection, which is what a run with no
    readable scope must do.

    `expected_hosts` is the set the plan declares its fixtures reach, sent so a refusal can
    say which of the two refusals it was. It never widens the scope.

    `module` runs `python -m <module>` instead of a registry script: the recon chain's
    child (engine.recon_child) is engine code, not a tool, and it is the route that used
    to run in the app's own process where no child guard could reach it.

    `declarations` opens the one exchange a child may hold with this run
    (engine.duplex.DeclarationChannel): the pipes stay open, the child writes one JSON
    line per host before it fetches, and this function writes one answer line back. It is
    a keyword with no default on purpose - a caller has to construct a channel, and a
    channel cannot be constructed without saying what the exchange is for. A run without
    it keeps the old behaviour exactly: the job on stdin, closed, and the output
    collected when the child exits.
    """
    sandbox = work_dir()
    started = time.monotonic()
    started_wall = time.time()
    result: Dict[str, Any] = {
        "status": "ok",
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "missing_dependency": None,
        # Unmeasured is null with a reason, never zero: zero is a measurement,
        # and a durable record that says a run took no time is a claim nothing
        # supports. Every measured path below replaces both fields.
        "duration_ms": None,
        "duration_unknown_reason": "not_measured",
        "started_at": _iso(started_wall),
        "finished_at": None,
        "stdout_truncated": False,
        "stderr_truncated": False,
    }
    if scope_hosts is not None and not str(scope_list_name or "").strip():
        # A guard is installed with a list, and a refusal from it has to say whose
        # list refused. A caller that installs a scope without naming it is the
        # caller that knows what the list is, so the name is asked for here rather
        # than guessed in the child.
        raise ArgError(
            "a run that installs a scope names the list it installed (scope_list_name): "
            "a refusal that cannot say which list refused sends its reader to the wrong "
            "party")
    if not script_path and not module:
        raise ArgError("a run names either a tool script or a module")
    if script_path and module:
        raise ArgError("a run names one of a tool script and a module, not both")
    if script_path and not os.path.isfile(script_path):
        result.update(status="error", error_code="tool_file_missing",
                      message="Tool script is missing on the server.")
        return result

    argv = validate_argv(args, sandbox)
    # -s: no user site-packages, -B: never write .pyc into the repository. The
    # script's own directory stays on sys.path so a tool can still import a
    # sibling module. -E is deliberately not used: PYTHONPATH is needed for the
    # HackerOne header bootstrap, and build_env starts from an empty
    # environment so nothing from the server can leak in that way.
    if module:
        # -m needs the package's root on the path; the module's own directory is not
        # enough, and the child's cwd is the sandbox.
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env_extra_path = {"PYTHONPATH": root}
        command = [sys.executable, "-s", "-B", "-m", module] + argv
    else:
        env_extra_path = {}
        command = [sys.executable, "-s", "-B", script_path] + argv
    env_extra = dict(extra_env or {})
    if module:
        env_extra.update(env_extra_path)
    # The header bootstrap gets a directory of its own for this run, inside the
    # sandbox. Python imports sitecustomize by name from PYTHONPATH, so a single
    # shared file was rewritten by every run in the process: a run whose child
    # started after another program's run had rewritten it imported the other
    # run's bootstrap and sent none of its own required headers, and a rewrite
    # caught in progress left a half-written file the child could not import at
    # all. A directory per run means nothing outside this run can touch the file
    # this run's child reads. cwd stays on the sandbox, which is the directory
    # argv paths are validated against.
    bootstrap = tempfile.mkdtemp(prefix="bootstrap-", dir=sandbox)
    # A tool that needs somewhere for a blind finding to call back to finds the
    # host here, with no per-run setup. Empty when the deployment has none, and
    # it never reaches the network: a tool run does not wait on the callback
    # service.
    from engine import oast

    try:
        env_extra.update(
            prepare_header_bootstrap(
                bootstrap, hackerone_handle, program_headers=program_headers,
                scope_hosts=scope_hosts, expected_hosts=expected_hosts,
                scope_list=scope_list_name
            )
        )
        env_extra.update(oast.tool_env())
        limit = timeout or timeout_seconds()
        try:
            child_env = build_env(sandbox, env_extra)
            if declarations is None:
                completed = subprocess.run(
                    command,
                    input=stdin_data if stdin_data is not None else "",
                    capture_output=True,
                    text=True,
                    timeout=limit,
                    cwd=sandbox,
                    env=child_env,
                    encoding="utf-8",
                    errors="replace",
                )
            else:
                completed = _run_declaring(
                    command, child_env, sandbox, stdin_data, limit, declarations
                )
            result["connections"] = _guard_connections(
                os.path.join(bootstrap, GUARD_LOG_NAME))
            result["guard"] = _guard_entries(
                os.path.join(bootstrap, GUARD_LOG_NAME))
            if declarations is not None:
                # What the parent's end of the exchange was: how many questions it
                # answered and how long deciding each one took. The round trip the
                # child waited is measured there and reported in the child's own
                # output, because that is the party that waited.
                result["declarations"] = declarations.summary()
        except subprocess.TimeoutExpired:
            result.update(
                status="timeout",
                error_code="tool_timeout",
                message="Tool did not finish within %d seconds." % limit,
                timed_out=True,
                duration_ms=int((time.monotonic() - started) * 1000),
                duration_unknown_reason=None,
                finished_at=_iso(time.time()),
            )
            return result
        except (OSError, ValueError) as exc:
            result.update(status="error", error_code="tool_failed",
                          message="Tool could not be started: %s" % exc)
            return result
    finally:
        shutil.rmtree(bootstrap, ignore_errors=True)

    stdout, out_cut = _truncate(_redact(completed.stdout or "", script_path))
    stderr, err_cut = _truncate(_redact(completed.stderr or "", script_path))
    missing = missing_dependency(completed.stderr or "")
    result.update(
        exit_code=completed.returncode,
        stdout=stdout,
        stderr=stderr,
        stdout_truncated=out_cut,
        stderr_truncated=err_cut,
        missing_dependency=missing,
        duration_ms=int((time.monotonic() - started) * 1000),
        duration_unknown_reason=None,
        finished_at=_iso(time.time()),
    )
    if missing:
        result.update(
            status="error",
            error_code="dependency_missing",
            message=(
                "Tool '%s' needs the Python package '%s', which the server cannot "
                "import. Declare it in requirements.txt and redeploy."
                % (_tool_name(script_path), missing)
            ),
        )
    elif completed.returncode != 0:
        result.update(status="error", error_code="tool_failed")
    if (out_cut or err_cut) and result["status"] == "ok":
        # Some of what the tool said was dropped, so the run is not whole.
        result["status"] = "partial"
        result["truncated"] = True
    # Only a run that says it sent a callback is asked about one. A run that
    # never asked for a callback pays nothing for this.
    block = callback_block(stdout)
    if block and block.get("sent"):
        result["callback"] = prove_callback(block)
    elif block:
        result["callback"] = dict(block, proven=False, reason="not_sent", interactions=[])
    if module:
        # The child's own bookkeeping, done here: a module that declares
        # `after_run(job, report)` is asked to file what it produced, in the
        # parent's process, where the store is. It reads the report the child
        # wrote rather than the copy trimmed for display, and a failure is
        # recorded on the result instead of changing the run's outcome.
        result["after_run"] = _after_run(module, stdin_data, completed.stdout or "")
    return result


def _after_run(module: str, stdin_data: Optional[str], stdout: str) -> Dict[str, Any]:
    """Ask a child module to file its own result, and never let that fail the run."""
    try:
        import importlib
        import json as _json

        target = importlib.import_module(module)
        hook = getattr(target, "after_run", None)
        if hook is None:
            return {}
        job = _json.loads(stdin_data) if stdin_data else {}
        report = _json.loads(stdout) if stdout.strip() else {}
        if not isinstance(report, dict):
            return {"error": "the report is not an object"}
        outcome = hook(job, report)
        return outcome if isinstance(outcome, dict) else {"recorded": bool(outcome)}
    except Exception as exc:  # noqa: BLE001 - the record must not fail the run
        return {"error": "%s: %s" % (type(exc).__name__, str(exc)[:160])}
