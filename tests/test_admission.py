# -*- coding: utf-8 -*-
"""Admission: what a tool has to be before the registry will run it.

Four conditions, every one of them read from the syntax tree rather than from the
text, so a comment, a docstring or a differently spaced call cannot slip past,
and so a word like `eval` inside a sentence is not mistaken for a call:

1. Nothing turns certificate verification off. A request with `verify=False`, a
   context with `ssl.CERT_NONE`, or `ssl._create_unverified_context()`.
2. Nothing runs a shell, evaluates a string, imports by name or deserialises
   untrusted bytes: `os.system`, `os.popen`, `eval`, `exec`, `__import__`,
   `pickle.loads`, `yaml.load`, `shutil.rmtree`, `subprocess.*`.
3. Nothing catches everything and passes. `except Exception: pass` and
   `except: pass` hide a failure that the evidence contract needs to see; a
   narrow handler such as `except OSError: pass` says what it expects and is
   correct code.
4. The record carries the sha256 of the bytes on disk, so the registry proves
   the script that was reviewed is the script that runs.

Where this lives, and why not in the runner: `engine/runner.py` starts every tool
subprocess, and a check there would cost a parse on every request and would
refuse a tool after a user asked for it. Admission is a property of the
catalogue, not of a run, so it is a test: a tool that fails it never reaches
main, and CI refuses the commit rather than the request.

The exceptions below are the whole list. Each one names the call it allows and
says why in a sentence, so a reader can review the decision without reading the
tool. A stale entry - one whose call the tool no longer makes - fails a test, so
the list cannot quietly grow.

Refreshing the hashes after an intentional edit:

    python scripts/seal_tool_hashes.py --write     # recompute every record
    python scripts/seal_tool_hashes.py --check     # what CI runs
"""
from __future__ import annotations

import ast
import hashlib
import os
import sys

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine.registry import Registry  # noqa: E402

REGISTRY = Registry(os.path.join(BASE_DIR, "data"))
HASH_FIELD = "code_sha256"

# Calls a tool may make only when it is on this list, with the reason written
# down. Keyed by tool id, then by the call as the syntax tree resolves it.
EXCEPTIONS = {
    "nuclei_scan": {
        "subprocess.run": (
            "nuclei is a separate binary this tool drives; the run is the point of "
            "the tool, the argv is built from validated fields, and the run carries "
            "the run's timeout and is killed on it."
        ),
        "subprocess.Popen": (
            "the same nuclei binary, started so its output can be read while it runs "
            "and the process can be killed when the run is over."
        ),
    },
    "rea_adapter": {
        "subprocess.Popen": (
            "the one process it starts is the pinned REA server, resolved from the "
            "installed distribution's own console-script metadata rather than from a "
            "path a caller supplies, started over stdio with a scrubbed environment, "
            "spoken to in newline-delimited JSON-RPC, and killed at the wrapper's own "
            "timeout. Every admission condition around it is enforced in the tool and "
            "proved in tests/test_rea_adapter.py."
        ),
    },
    "hardcoded_keys": {
        "shutil.rmtree": (
            "removes the temporary directory this tool created itself, holding the "
            "sample it wrote; the path is the one tempfile.mkdtemp returned."
        ),
    },
}

SUBPROCESS_CALLS = {
    "run", "Popen", "call", "check_call", "check_output", "getoutput",
    "getstatusoutput",
}

BANNED_CALLS = {
    "os.system", "os.popen", "eval", "exec", "__import__", "pickle.loads",
    "pickle.load", "marshal.loads", "yaml.load", "shutil.rmtree",
}

BROAD_HANDLER_NAMES = {"Exception", "BaseException"}


# ---------------------------------------------------------------------------
# Reading a script
# ---------------------------------------------------------------------------
def parse(source):
    return ast.parse(source)


def _dotted(node):
    """`a.b.c` for an attribute chain, or None when it is not one."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _import_aliases(tree):
    """The names this file gave the modules it imported."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                aliases[name.asname or name.name.split(".")[0]] = name.name
        elif isinstance(node, ast.ImportFrom):
            for name in node.names:
                aliases[name.asname or name.name] = "%s.%s" % (node.module or "", name.name)
    return aliases


def _resolved_call(call, aliases):
    """The call's name with the file's own import aliases resolved."""
    name = _dotted(call.func)
    if name is None:
        return None
    if "." not in name:
        return aliases.get(name, name)
    head, _, tail = name.partition(".")
    if head in aliases and not aliases[head].startswith("."):
        return aliases[head] + "." + tail
    return name


def _is_false_constant(node):
    return isinstance(node, ast.Constant) and (node.value is False or node.value == 0)


def _broad_handler(handler):
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name) and handler.type.id in BROAD_HANDLER_NAMES:
        return True
    if isinstance(handler.type, ast.Tuple):
        return any(
            isinstance(item, ast.Name) and item.id in BROAD_HANDLER_NAMES
            for item in handler.type.elts
        )
    return False


def _only_pass(body):
    return bool(body) and all(isinstance(node, ast.Pass) for node in body)


# ---------------------------------------------------------------------------
# The four rules. Each returns (kind, line, detail) tuples.
# ---------------------------------------------------------------------------
def verification_off(tree):
    """A request or a context that stops checking the certificate."""
    found = []
    aliases = _import_aliases(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "verify" and _is_false_constant(keyword.value):
                    found.append((
                        "verify=False",
                        node.lineno,
                        "%s(..., verify=False)" % (_resolved_call(node, aliases) or "a request"),
                    ))
            name = _resolved_call(node, aliases) or ""
            if name.endswith("_create_unverified_context"):
                found.append(("unverified_context", node.lineno,
                              "%s() builds a context that checks nothing" % name))
        elif isinstance(node, ast.Attribute) and node.attr == "CERT_NONE":
            found.append(("CERT_NONE", node.lineno,
                          "%s turns verification off" % (_dotted(node) or "CERT_NONE")))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (isinstance(target, ast.Attribute) and target.attr == "verify_mode"
                        and _is_false_constant(node.value)):
                    found.append(("CERT_NONE", node.lineno,
                                  "%s = 0 turns verification off" % _dotted(target)))
    return found


def escape_calls(tree):
    """A call that runs a shell, evaluates text, imports by name or unpickles."""
    found = []
    aliases = _import_aliases(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _resolved_call(node, aliases)
        if not name:
            continue
        if name in BANNED_CALLS:
            found.append((name, node.lineno, "%s(...)" % name))
        elif name.startswith("subprocess.") and name.split(".", 1)[1] in SUBPROCESS_CALLS:
            found.append((name, node.lineno, "%s(...)" % name))
    return found


def swallowed_errors(tree):
    """A handler that catches everything and does nothing with it."""
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        for handler in node.handlers:
            if _broad_handler(handler) and _only_pass(handler.body):
                caught = ast.unparse(handler.type) if handler.type is not None else "everything"
                found.append((
                    "swallow",
                    handler.lineno,
                    "except %s: pass" % caught,
                ))
    return found


def admission_findings(source, tool_id=""):
    """Every refusal for one script, with the tool's declared exceptions applied."""
    tree = parse(source)
    allowed = EXCEPTIONS.get(tool_id, {})
    out = []
    for kind, line, detail in verification_off(tree) + escape_calls(tree) + swallowed_errors(tree):
        if kind in allowed:
            continue
        out.append((kind, line, detail))
    return sorted(out, key=lambda item: (item[1], item[0]))


# ---------------------------------------------------------------------------
# Rule 4: the record proves which bytes were reviewed
# ---------------------------------------------------------------------------
def script_bytes(registry, tool):
    path = registry.script_path(tool)
    with open(path, "rb") as handle:
        return handle.read()


def recorded_hash(tool):
    value = tool.get(HASH_FIELD)
    return value.strip() if isinstance(value, str) else ""


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# The tests
# ---------------------------------------------------------------------------
TOOLS = sorted(REGISTRY.tools, key=lambda tool: tool.get("id") or "")


@pytest.mark.parametrize("tool", TOOLS, ids=lambda tool: tool.get("id"))
def test_tool_is_admitted(tool):
    """Rules 1-3: the code a user will run carries none of the four defects."""
    path = REGISTRY.script_path(tool)
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        source = handle.read()
    findings = admission_findings(source, tool["id"])
    assert findings == [], "%s is refused:\n%s" % (
        tool["id"],
        "\n".join("  line %d: %s - %s" % (line, kind, detail)
                  for kind, line, detail in findings),
    )


@pytest.mark.parametrize("tool", TOOLS, ids=lambda tool: tool.get("id"))
def test_record_hash_matches_disk(tool):
    """Rule 4: the hash in the record is the hash of the file that runs."""
    recorded = recorded_hash(tool)
    assert recorded, (
        "%s has no %s in data/tools.json; run scripts/seal_tool_hashes.py --write"
        % (tool["id"], HASH_FIELD)
    )
    actual = digest(script_bytes(REGISTRY, tool))
    assert recorded == actual, (
        "%s: the record says %s but %s hashes to %s. A reviewed script was edited; "
        "review the change and re-seal it." % (tool["id"], recorded[:12],
                                               os.path.basename(REGISTRY.script_path(tool)),
                                               actual[:12])
    )


def test_every_script_on_disk_has_a_record():
    """An unregistered script is a tool nobody admitted."""
    from engine.registry import integrity_report

    report = integrity_report(REGISTRY)
    assert report["unregistered_scripts"] == []
    assert report["missing_script"] == []


def test_the_gate_refuses_what_it_says():
    """The gate is proven on code written to trip each rule.

    A rule that stopped firing would make every tool pass, so this test is what
    keeps the four conditions honest.
    """
    refused = {
        "verify_false": "import requests\nrequests.get('https://x', verify=False)\n",
        "verify_zero": "import requests\nrequests.get('https://x', verify=0)\n",
        "cert_none": ("import ssl\nctx = ssl.create_default_context()\n"
                      "ctx.verify_mode = ssl.CERT_NONE\n"),
        "cert_none_by_value": "import ssl\nctx = ssl.create_default_context()\nctx.verify_mode = 0\n",
        "unverified_context": "import ssl\nctx = ssl._create_unverified_context()\n",
        "os_system": "import os\nos.system('id')\n",
        "os_popen": "import os\nos.popen('id')\n",
        "eval": "eval('1 + 1')\n",
        "exec": "exec('x = 1')\n",
        "dunder_import": "__import__('os')\n",
        "pickle_loads": "import pickle\npickle.loads(b'')\n",
        "yaml_load": "import yaml\nyaml.load('a: 1')\n",
        "rmtree": "import shutil\nshutil.rmtree('/tmp/x')\n",
        "subprocess_run": "import subprocess\nsubprocess.run(['id'])\n",
        "subprocess_aliased": "from subprocess import run\nrun(['id'])\n",
        "swallow_broad": "try:\n    pass\nexcept Exception:\n    pass\n",
        "swallow_bare": "try:\n    pass\nexcept:\n    pass\n",
        "swallow_tuple": "try:\n    pass\nexcept (ValueError, Exception):\n    pass\n",
    }
    for name, source in refused.items():
        assert admission_findings(source), "the gate let %s through" % name

    allowed = {
        "narrow_handler": "try:\n    pass\nexcept OSError:\n    pass\n",
        "narrow_tuple": "try:\n    pass\nexcept (OSError, ValueError):\n    pass\n",
        "handler_with_work": "try:\n    pass\nexcept Exception:\n    print('failed')\n",
        "verify_flag": ("import requests\nVERIFY = True\n"
                        "requests.get('https://x', verify=VERIFY)\n"),
        "words_in_a_string": "NOTE = 'never eval() and never verify=False'\n",
        "lookalike_method": "obj.evaluate()\nobj.popen_like()\n",
    }
    for name, source in allowed.items():
        assert admission_findings(source) == [], "the gate refused %s" % name


def test_exceptions_are_reviewable():
    """Every exception names a registered tool, a call it makes, and a reason."""
    for tool_id, calls in EXCEPTIONS.items():
        tool = REGISTRY.get(tool_id)
        assert tool is not None, "the exception names an unregistered tool: %s" % tool_id
        path = REGISTRY.script_path(tool)
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            tree = parse(handle.read())
        made = {name for name, _line, _detail in escape_calls(tree)}
        for call, reason in calls.items():
            assert call in made, (
                "%s no longer calls %s, so its exception is stale" % (tool_id, call)
            )
            assert len(reason.strip()) > 40, (
                "the exception for %s in %s needs a reason a reader can review"
                % (call, tool_id)
            )


def test_no_exception_covers_a_verification_or_a_swallowed_error():
    """The exception list is for calls that run something, and nothing else.

    Turning off verification and hiding a failure are never allowed on this
    list: the first has a flag (`data/scripts/_tls.py`) and the second has a
    handler that says what it expects.
    """
    forbidden = {"verify=False", "CERT_NONE", "unverified_context", "swallow"}
    for tool_id, calls in EXCEPTIONS.items():
        for call in calls:
            assert call not in forbidden, "%s may not be excepted in %s" % (call, tool_id)
