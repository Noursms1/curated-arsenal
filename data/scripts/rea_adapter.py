"""One gated path from this repository to REA, for the disassembly and reassembly the owner scoped it to.

REA (`morluto/rea`) is an MCP server that recovers functions from binaries through a
provider. The owner's decision is that it stays for disassembly and reassembly as
suits the files - narrower than adopting it, wider than refusing it. This wrapper is
the only way anything of REA runs from here, and every condition in
`docs/REA-ADMISSION.md` is enforced here rather than described there:

  * **the pinned version** - the installed distribution has to report exactly
    `7.2.0`; a different one is refused by name, not tolerated;
  * **Ghidra only** - the provider is passed explicitly on every call, and a
    configuration naming Hopper, IDA or JEB is refused before the server is started;
  * **an allow-list of two capabilities** - `disassemble` and `reassemble`; the
    server's own tool list is read at the handshake and anything outside the list is
    refused by name rather than called;
  * **stdio only** - the wrapper speaks newline-delimited JSON-RPC over the server's
    standard streams and refuses an HTTP configuration, because REA's own contract
    describes that listener as plain HTTP with no TLS and no client authentication;
  * **no installation at run time** - the wrapper resolves the console script from
    the installed distribution's metadata and refuses when it is absent; it never
    invokes a package manager and never fetches anything;
  * **the run's identity** - the program and the target travel with the call and are
    recorded in the payload, so a call nobody can attribute cannot be made;
  * **the answer is a claim** - what comes back is recorded as REA's answer with the
    version, the provider and the tool that produced it, and `claims` says what it
    is worth until something compares it.

Declared limits: zero network requests; one local binary inside the run's sandbox;
one pinned distribution; nothing installed, provisioned or fetched; the wrapper
parses the protocol's envelope and does not validate REA's analysis, so an answer
from a wrong provider and a right one look alike in this payload - the comparison
against `elf_surface` is what separates them, and it is not done here.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import selectors
import subprocess
import sys
import time

import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402

BASE_DIR = _sibling_os.path.dirname(_sibling_os.path.dirname(_sibling_os.path.dirname(
    _sibling_os.path.abspath(__file__))))
if BASE_DIR not in _sibling_sys.path:
    _sibling_sys.path.insert(0, BASE_DIR)
from engine import runner  # noqa: E402

REFUSAL_CLASSES = (
    "not_a_local_file",
    "unreadable",
    "rea_absent",
    "version_mismatch",
    "protocol_mismatch",
    "provider_not_permitted",
    "tool_not_permitted",
    "transport_not_permitted",
    "server_error",
)

PACKAGE = "rea-agents"
PINNED_VERSION = "7.2.0"
PROTOCOL_VERSION = "2024-11-05"
ALLOWED_PROVIDERS = ("ghidra",)
# The two capabilities the owner scoped. The names are the ones a call is made
# with, and the server's own tool list is read at the handshake: a version that
# renames them is refused by name rather than called with a name nothing answers.
ALLOWED_TOOLS = ("disassemble", "reassemble")
ENTRY_POINT_NAME = "rea-agents"
DEFAULT_TIMEOUT = 30
OUTPUT_LIMIT = 200000
BINARY_LIMIT = 512 * 1024 * 1024


class Refusal(Exception):
    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def _refuse(kind, detail):
    print(json.dumps({"tool": "rea_adapter", "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def _installed():
    """The installed REA distribution, or the reason there is none."""
    try:
        distribution = importlib.metadata.distribution(PACKAGE)
    except importlib.metadata.PackageNotFoundError:
        raise Refusal("rea_absent",
                      "%s is not installed in this environment; the wrapper does not install it, "
                      "and a run that fetched it would be a run that provisioned its own toolchain"
                      % PACKAGE)
    version = distribution.version
    if version != PINNED_VERSION:
        raise Refusal("version_mismatch",
                      "%s is installed at %s and this wrapper is pinned to %s: the MCP contract is a "
                      "session protocol, so a different minor is a different set of tool shapes"
                      % (PACKAGE, version, PINNED_VERSION))
    entry_points = [point for point in distribution.entry_points
                    if point.group == "console_scripts" and point.name == ENTRY_POINT_NAME]
    if not entry_points:
        raise Refusal("rea_absent",
                      "%s %s carries no %r console script; there is no entry point to speak to"
                      % (PACKAGE, version, ENTRY_POINT_NAME))
    return {"version": version, "entry_point": entry_points[0].value}


def _server_argv(entry_point):
    """The command that starts the server over stdio, with nothing installed at run time.

    The console script a distribution writes is a two-line import of the entry
    point's function, so importing the same function and calling it is the same
    server without depending on where the script was written. It is the same
    interpreter, the same environment, and no package manager in the path.
    """
    module, _, function = entry_point.partition(":")
    bootstrap = ("import sys; from %s import %s as entry; sys.exit(entry())"
                 % (module, function))
    return [sys.executable, "-c", bootstrap]


class Session:
    """A newline-delimited JSON-RPC session with one server, over its own stdio."""

    def __init__(self, argv, timeout):
        self.timeout = timeout
        self.next_id = 0
        self.stderr_tail = ""
        try:
            self.process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=_child_env(),
                cwd=os.getcwd(),
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as failure:
            raise Refusal("rea_absent", "the server could not be started: %s" % failure)

    def _read_message(self):
        """One JSON-RPC message, or the reason the stream carried none."""
        selector = selectors.DefaultSelector()
        selector.register(self.process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + self.timeout
        buffer = ""
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Refusal("server_error",
                                  "the server did not answer within %d seconds" % self.timeout)
                if not selector.select(remaining):
                    continue
                line = self.process.stdout.readline()
                if not line:
                    self.stderr_tail = self._drain_stderr()
                    raise Refusal("server_error",
                                  "the server closed its output before answering%s"
                                  % (": " + self.stderr_tail if self.stderr_tail else ""))
                buffer += line
                try:
                    return json.loads(buffer)
                except ValueError:
                    # A pretty-printed or multi-line frame is still one message.
                    if len(buffer) > OUTPUT_LIMIT:
                        raise Refusal("server_error", "the server's answer is larger than this "
                                                      "wrapper reads (%d bytes)" % OUTPUT_LIMIT)
                    continue
        finally:
            selector.close()

    def _drain_stderr(self):
        try:
            return (self.process.stderr.read() or "").strip()[-400:]
        except (OSError, ValueError):
            return ""

    def send(self, payload):
        try:
            self.process.stdin.write(json.dumps(payload) + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError) as failure:
            raise Refusal("server_error", "the server closed its input: %s" % failure)

    def request(self, method, params):
        self.next_id += 1
        identifier = self.next_id
        self.send({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
        while True:
            message = self._read_message()
            if not isinstance(message, dict):
                raise Refusal("protocol_mismatch", "a message that is not a JSON-RPC object arrived")
            if message.get("id") != identifier:
                # A notification or an answer to something else: read past it.
                continue
            if "error" in message:
                raise Refusal("server_error", "the server refused %s: %s"
                              % (method, json.dumps(message["error"])[:400]))
            if "result" not in message:
                raise Refusal("protocol_mismatch",
                              "the answer to %s carries neither a result nor an error" % method)
            return message["result"]

    def notify(self, method, params=None):
        self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self):
        try:
            self.process.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            self.process.terminate()
            self.process.wait(timeout=5)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            try:
                self.process.kill()
            except OSError:
                pass


def _child_env():
    """The environment the server gets: this run's own, with nothing added."""
    keep = ("PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
            "PYTHONPATH", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE", "SYSTEMROOT")
    return {name: os.environ[name] for name in keep if name in os.environ}


def _confine(path):
    """The binary has to be a file inside this run's sandbox, and nothing else.

    The sandbox is the working directory this run was started in: the runner
    validates every path argument against the same directory and starts the tool
    inside it, so a tool that confined itself to anything else would be checking a
    different boundary from the one the run was gated on.
    """
    sandbox = os.path.realpath(os.getcwd())
    real = os.path.realpath(path)
    if not os.path.isfile(real):
        raise Refusal("not_a_local_file", "%r is not a file this run can read" % path)
    if not (real == sandbox or real.startswith(sandbox + os.sep)):
        raise Refusal("not_a_local_file",
                      "%r is outside this run's sandbox (%s); a tool that reads what it is pointed at "
                      "anywhere on the host is not a tool this wrapper will start" % (path, sandbox))
    if os.path.getsize(real) > BINARY_LIMIT:
        raise Refusal("unreadable", "%r is larger than the %d byte limit" % (path, BINARY_LIMIT))
    return real


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", required=True, help="local binary inside this run's sandbox")
    parser.add_argument("--program", required=True, help="the program this file is being read for")
    parser.add_argument("--tool", default="disassemble",
                        help="the capability to ask for: one of %s" % ", ".join(ALLOWED_TOOLS))
    parser.add_argument("--provider", default="ghidra", help="the disassembly provider")
    parser.add_argument("--function", default="", help="the function to look at, when one is named")
    parser.add_argument("--transport", default="stdio", help="stdio only")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    _contract.count_reads()

    try:
        if args.transport != "stdio":
            raise Refusal("transport_not_permitted",
                          "transport %r is not admitted: the wrapper speaks stdio only, because REA's "
                          "HTTP listener is plain HTTP with no client authentication" % args.transport)
        if args.provider not in ALLOWED_PROVIDERS:
            raise Refusal("provider_not_permitted",
                          "provider %r is not admitted: Ghidra is the only one whose licence this "
                          "repository can carry" % args.provider)
        if args.tool not in ALLOWED_TOOLS:
            raise Refusal("tool_not_permitted",
                          "%r is not one of the two capabilities the owner scoped (%s)"
                          % (args.tool, ", ".join(ALLOWED_TOOLS)))
        if not (args.program or "").strip():
            raise Refusal("server_error", "a call with no program is a call nobody can attribute")

        binary = _confine(args.binary)
        digest = hashlib.sha256(open(binary, "rb").read()).hexdigest()
        installed = _installed()
        server = _server_argv(installed["entry_point"])

        session = Session(server, args.timeout)
        try:
            greeting = session.request("initialize", {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "curated-arsenal-rea-adapter", "version": "1.0.0"},
            })
            session.notify("notifications/initialized")
            answered = (greeting or {}).get("protocolVersion")
            if answered != PROTOCOL_VERSION:
                raise Refusal("protocol_mismatch",
                              "the server answered protocol %r and this wrapper pins %r"
                              % (answered, PROTOCOL_VERSION))
            reported = ((greeting or {}).get("serverInfo") or {}).get("version")
            if reported != PINNED_VERSION:
                # The distribution's metadata says one thing and the server that
                # answered says another: the pin is on what runs, not on what was
                # installed.
                raise Refusal("version_mismatch",
                              "the server that answered reports version %r and this wrapper is "
                              "pinned to %r" % (reported, PINNED_VERSION))
            advertised = session.request("tools/list", {})
            names = [tool.get("name") for tool in (advertised or {}).get("tools", [])
                     if isinstance(tool, dict)]
            if args.tool not in names:
                raise Refusal("tool_not_permitted",
                              "the server does not advertise %r; it advertises %s. A name nothing "
                              "answers is not a call this wrapper makes"
                              % (args.tool, ", ".join(sorted(name for name in names if name)) or "nothing"))
            outside = sorted(name for name in names if name and name not in ALLOWED_TOOLS)
            answer = session.request("tools/call", {
                "name": args.tool,
                "arguments": {"path": binary, "provider": args.provider,
                              "function": args.function} if args.function else
                             {"path": binary, "provider": args.provider},
            })
        finally:
            session.close()
    except Refusal as refusal:
        return _refuse(refusal.kind, refusal.detail)

    text = []
    for block in (answer or {}).get("content", []) if isinstance(answer, dict) else []:
        if isinstance(block, dict) and block.get("type") == "text":
            text.append(str(block.get("text", "")))
    if not text:
        return _refuse("server_error", "the answer carried no text content this wrapper reads")

    body = "\n".join(text)
    findings = [_contract.finding(
        title="REA %s answered for %s" % (args.tool, os.path.basename(binary)),
        severity="low",
        confidence="tentative",
        kind="rea_%s_answer" % args.tool,
        detail="%s %s recovered %d character(s) for %s; the answer is recorded as REA's, "
               "not as a finding" % (PACKAGE, installed["version"], len(body), args.program),
        checked="one stdio MCP session with %s %s, provider %s, tool %s"
                % (PACKAGE, installed["version"], args.provider, args.tool),
        evidence_items=[_contract.evidence("rea_answer", args.tool, body)],
        why_it_matters="a decompiler's output is a reading of a binary, and the layer's rule is that "
                       "a reading becomes evidence only when something else agrees with it",
        remediation="compare the recovered functions against elf_surface's symbol and string map and "
                    "record any disagreement rather than resolving it in REA's favour.",
    )]

    payload = _contract.report(
        tool="rea_adapter",
        target=os.path.basename(binary),
        status="completed",
        summary="%s: REA %s answered a %s call for %s through Ghidra, %d character(s) of output."
                % (os.path.basename(binary), installed["version"], args.tool, args.program, len(body)),
        findings=findings,
        results={
            "tool": "rea_adapter",
            "status": "completed",
            "package": {"name": PACKAGE, "version": installed["version"],
                        "entry_point": installed["entry_point"], "installed": True},
            "protocol": {"version": PROTOCOL_VERSION, "transport": "stdio"},
            "provider": args.provider,
            "capability": args.tool,
            "program": args.program,
            "binary": {"path": binary, "sha256": digest,
                       "size": os.path.getsize(binary)},
            "advertised_tools": sorted(name for name in names if name),
            "outside_the_allow_list": outside,
            "answer": body[:OUTPUT_LIMIT],
            "answer_truncated": len(body) > OUTPUT_LIMIT,
            "claims": "this is REA's answer, recorded with the version, provider and tool that "
                      "produced it. It is not a proof: the wrapper does not validate the analysis, "
                      "and the comparison against elf_surface is what would make it evidence.",
            "limits": ["no network", "one local binary inside the run's sandbox",
                       "the pinned distribution only", "nothing installed or provisioned",
                       "the analysis is not validated here"],
        },
        extra={"binary_sha256": digest},
    )
    if args.json:
        print(json.dumps(payload, indent=1))
        return 0
    print(payload["summary"])
    print(body[:2000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
