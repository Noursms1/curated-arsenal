# CATEGORY: Code review
"""Follow a value from where a program reads it to where it is used dangerously.

A dangerous call is not a finding. `cursor.execute("... " + q)` is a finding only
when `q` came from outside, and the interesting part is the path: which name
carried it, through which assignments, to which line. This tool reports that path,
or says it could not find one.

Two bases, never merged into one number:

* a **flow** - a value that enters through a named source (a request field,
  `input()`, `sys.argv`, the environment) and reaches a sink. These are firm.
* a **name** - a function parameter whose name reads like user input (`path`,
  `url`, `cmd`). Nothing here proves it came from outside; it is a place to look.
  These are tentative and counted apart.

What it does not do: no sanitizer model beyond `int()`, `float()` and `bool()`
casts, no cross-file or inter-procedural tracking, no flow through a container
attribute, no JavaScript. A cast through `str()` is not a sanitiser. So silence
means "no flow of these shapes was found in the files that parsed", and the report
carries how many files parsed so silence can be read for what it is.

Zero network requests: it reads files it is given and prints what it found.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _contract  # noqa: E402

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS = 500
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", "dist", "build", "site-packages", ".mypy_cache", ".pytest_cache",
})

# Where a value enters. A dotted name matches itself and anything below it, so
# `request.args` covers `request.args.get`.
SOURCE_NAMES = frozenset({
    "input", "raw_input",
    "request.args", "request.args.get", "request.form", "request.form.get",
    "request.json", "request.json.get", "request.get_json", "request.data",
    "request.values", "request.values.get", "request.cookies", "request.cookies.get",
    "request.headers", "request.headers.get", "request.files", "request.query_string",
    "request.full_path", "request.path", "request.url",
    "sys.argv", "os.environ.get", "os.environ", "os.getenv",
})

# A parameter named like this is a place to look, not a proven source. The
# suffixes catch the same intent in a name we have not listed.
SUSPICIOUS_NAMES = frozenset({
    "input", "data", "payload", "query", "param", "params", "user_input", "userid",
    "user_id", "userdata", "user_data", "name", "username", "user_name", "filename",
    "file", "filepath", "file_path", "path", "url", "uri", "target", "host",
    "hostname", "endpoint", "cmd", "command", "script", "code", "source", "text",
    "content", "value", "token", "key", "api_key", "apikey", "q", "sql", "stmt",
    "table", "column", "order", "sort", "redirect", "next", "dest", "destination",
})
SUSPICIOUS_SUFFIXES = (
    "_id", "_input", "_data", "_name", "_path", "_file", "_url", "_uri", "_host",
    "_target", "_cmd", "_token", "_key", "_secret", "_pwd", "_password", "_query",
)

# The only casts treated as making a value safe: a number cannot carry a payload.
CASTS = frozenset({"int", "float", "bool"})

# Sinks. `last` is the attribute or function name as written; `dotted` matches a
# full name when the object matters.
RULES = {
    "sql_injection": {
        "cwe": "CWE-89", "severity": "critical",
        "title": "SQL built from a value that came from outside",
        "remediation": "Bind the value as a parameter (`execute(sql, (value,))`) so the "
                       "driver sends it as data, and never concatenate or format it into "
                       "the statement.",
    },
    "command_injection": {
        "cwe": "CWE-78", "severity": "critical",
        "title": "OS command built from a value that came from outside",
        "remediation": "Pass an argument list with no shell (`subprocess.run([...], "
                       "shell=False)`), and never build the command string from input.",
    },
    "argument_injection": {
        "cwe": "CWE-88", "severity": "high",
        "title": "Value from outside becomes an argument to a process",
        "remediation": "The call already passes a list and no shell, which is why this is not "
                       "shell injection: the value is still an argument, so validate it "
                       "against what the program accepts, and never let it start with `-` "
                       "unless the option it selects is one the caller may choose.",
    },
    "path_traversal": {
        "cwe": "CWE-22", "severity": "high",
        "title": "File path built from a value that came from outside",
        "remediation": "Resolve the path against a fixed base with `os.path.realpath` and "
                       "refuse anything that leaves it.",
    },
    "code_injection": {
        "cwe": "CWE-95", "severity": "critical",
        "title": "Text evaluated as code",
        "remediation": "Remove the dynamic evaluation; parse with `ast.literal_eval` or an "
                       "explicit table of allowed operations.",
    },
    "insecure_deserialisation": {
        "cwe": "CWE-502", "severity": "critical",
        "title": "Untrusted bytes deserialised",
        "remediation": "Use a data format (JSON) or a loader that cannot construct objects.",
    },
    "ssrf": {
        "cwe": "CWE-918", "severity": "critical",
        "title": "Request URL built from a value that came from outside",
        "remediation": "Allow-list the hosts that may be fetched, and resolve before the "
                       "request so a redirect or a name cannot reach an internal address.",
    },
    "unsafe_api": {
        "cwe": "", "severity": "medium",
        "title": "Unsafe call with no flow found",
        "remediation": "Use the safe form of the call.",
    },
}


def _dotted(node):
    """`a.b.c` for an attribute chain, or '' when it is not one."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _is_source_name(name):
    if not name:
        return False
    for source in SOURCE_NAMES:
        if name == source or name.startswith(source + "."):
            return True
    return False


def _is_string_build(node):
    """Whether this expression builds a string, which is the shape a shell reads as one.

    A list concatenation is not a string build: `[sys.executable, path] + argv` keeps
    the shell out of the call, and treating it as a command string was a false
    positive on the first real tree this was pointed at.
    """
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp):
        leftmost = node
        while isinstance(leftmost, ast.BinOp):
            leftmost = leftmost.left
        return not isinstance(leftmost, (ast.List, ast.Tuple))
    if isinstance(node, ast.Call):
        name = _dotted(node.func) or ""
        return name.rsplit(".", 1)[-1] in ("format", "join")
    return False


def _looks_like_input(name):
    if not isinstance(name, str) or not name:
        return False
    low = name.lower()
    return low in SUSPICIOUS_NAMES or any(low.endswith(suffix) for suffix in SUSPICIOUS_SUFFIXES)


class _Analyzer(ast.NodeVisitor):
    """One file. State is copied entering a function and restored leaving it."""

    def __init__(self, source, filename):
        self.source = source
        self.filename = filename
        self.lines = source.splitlines()
        # name -> {"label": str, "basis": "source"|"name", "path": [str, ...]}
        self.origins = {}
        self.findings = []
        self._seen = set()
        self._function = "<module>"

    # ---------------------------------------------------------------- origins
    def _source_origin(self, node):
        """A value that enters here, or None."""
        if isinstance(node, ast.Call):
            name = _dotted(node.func) or ""
            if _is_source_name(name):
                return {"label": name, "basis": "source", "path": []}
            return None
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            name = _dotted(node if isinstance(node, ast.Attribute) else node.value) or ""
            if _is_source_name(name):
                return {"label": name, "basis": "source", "path": []}
            return None
        if isinstance(node, ast.Name):
            if node.id in self.origins:
                return self.origins[node.id]
            if _looks_like_input(node.id):
                # A bare name that reads like input and is not otherwise known:
                # only a parameter gets here, and the basis says so.
                return {"label": "parameter %r" % node.id, "basis": "name", "path": []}
        return None

    def _origin(self, node):
        """The first tainted thing inside an expression, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.origins.get(node.id)
        if isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.BinOp):
            return self._origin(node.left) or self._origin(node.right)
        if isinstance(node, ast.BoolOp):
            # `request.get_json() or {}` is the ordinary way a request value is
            # given a default. Without this the whole expression read as constant,
            # and the largest module in the first real tree went unreported.
            for value in node.values:
                found = self._origin(value)
                if found:
                    return found
            return None
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                found = self._origin(part)
                if found:
                    return found
            return None
        if isinstance(node, ast.FormattedValue):
            return self._origin(node.value)
        if isinstance(node, ast.NamedExpr):
            return self._origin(node.value)
        if isinstance(node, ast.Subscript):
            return self._source_origin(node) or self._origin(node.value)
        if isinstance(node, ast.Attribute):
            return self._source_origin(node) or self._origin(node.value)
        if isinstance(node, ast.Call):
            found = self._source_origin(node)
            if found:
                return found
            name = _dotted(node.func) or ""
            if name.rsplit(".", 1)[-1] in CASTS:
                # A cast to a number cannot carry a payload. This is the only
                # sanitiser this tool models, and it is named in the docstring.
                return None
            if isinstance(node.func, ast.Attribute):
                # `body.get("id")` and `q.strip()` carry the receiver's taint: a method
                # on a tainted object returns something derived from it. Without this
                # the first link of almost every real chain was dropped.
                found = self._origin(node.func.value)
                if found:
                    return found
            for arg in node.args:
                found = self._origin(arg)
                if found:
                    return found
            for keyword in node.keywords:
                found = self._origin(keyword.value)
                if found:
                    return found
            return None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for element in node.elts:
                found = self._origin(element)
                if found:
                    return found
            return None
        if isinstance(node, ast.Dict):
            for key in node.keys:
                found = self._origin(key) if key is not None else None
                if found:
                    return found
            for value in node.values:
                found = self._origin(value)
                if found:
                    return found
            return None
        if isinstance(node, ast.IfExp):
            return self._origin(node.body) or self._origin(node.orelse)
        return None

    # ---------------------------------------------------------------- findings
    def _snippet(self, line):
        if 0 < line <= len(self.lines):
            return self.lines[line - 1].strip()[:160]
        return ""

    def _add(self, node, rule, origin, *, basis=None, sink=""):
        line = getattr(node, "lineno", 0)
        column = getattr(node, "col_offset", 0)
        key = (self._function, line, column, rule)
        if key in self._seen:
            return
        self._seen.add(key)
        spec = RULES[rule]
        basis = basis or (origin or {}).get("basis") or "unsafe_api"
        label = (origin or {}).get("label") or ""
        path = list((origin or {}).get("path") or [])
        if basis == "name":
            confidence = "tentative"
        elif basis == "unsafe_api":
            confidence = "firm"
        else:
            confidence = "firm"
        where = "%s:%d" % (self.filename, line)
        if basis == "source":
            detail = "%s reads %s into %s, and %s at %s uses it." % (
                self._function, label, " -> ".join(path) or "the value", sink or "a call", where)
        elif basis == "name":
            detail = ("%s takes %s, which reads like outside input by its name only, and "
                      "%s at %s uses it. Nothing here shows where the value came from." % (
                          self._function, label, sink or "a call", where))
        else:
            detail = "%s calls %s at %s with no value shown to have come from outside." % (
                self._function, sink or "an unsafe call", where)
        evidence = [_contract.evidence("code", where, self._snippet(line))]
        finding = _contract.finding(
            title=spec["title"],
            severity=spec["severity"],
            confidence=confidence,
            kind=rule,
            detail=detail,
            checked="static read of the file; no request was sent and nothing was executed",
            why_it_matters=("a value the caller controls reaches a call that gives it meaning; "
                            "what that is worth depends on the caller and on whether the "
                            "value is really outside"),
            remediation=spec["remediation"],
            evidence_items=evidence,
        )
        finding.update({
            "file": self.filename,
            "line": line,
            "column": column,
            "rule": rule,
            "cwe": spec["cwe"],
            "basis": basis,
            "function": self._function,
            "flow": {"source": label, "path": path, "sink": sink or ""} if basis == "source" else None,
        })
        self.findings.append(finding)

    # ---------------------------------------------------------------- visitors
    def visit_FunctionDef(self, node):
        saved = (self.origins, self._function)
        self.origins = dict(self.origins)
        self._function = node.name
        arguments = list(getattr(node.args, "posonlyargs", [])) + list(node.args.args) + \
            list(node.args.kwonlyargs)
        extra = [node.args.vararg, node.args.kwarg]
        for argument in arguments + [item for item in extra if item is not None]:
            if _looks_like_input(argument.arg):
                self.origins[argument.arg] = {
                    "label": "parameter %r" % argument.arg, "basis": "name", "path": []}
        self.generic_visit(node)
        self.origins, self._function = saved

    visit_AsyncFunctionDef = visit_FunctionDef

    def _bind(self, target, origin):
        if not isinstance(target, ast.Name) or origin is None:
            return
        path = list(origin.get("path") or [])
        if target.id not in path:
            path.append(target.id)
        self.origins[target.id] = {
            "label": origin["label"], "basis": origin["basis"], "path": path}

    def visit_Assign(self, node):
        origin = self._origin(node.value)
        for target in node.targets:
            self._bind(target, origin)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._bind(node.target, self._origin(node.value))
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        origin = self._origin(node.value) or self.origins.get(
            node.target.id if isinstance(node.target, ast.Name) else "")
        self._bind(node.target, origin)
        self.generic_visit(node)

    def visit_NamedExpr(self, node):
        self._bind(node.target, self._origin(node.value))
        self.generic_visit(node)

    def visit_For(self, node):
        # A loop over a tainted collection yields tainted items.
        origin = self._origin(node.iter)
        if origin is not None:
            if isinstance(node.target, ast.Name):
                self._bind(node.target, origin)
            elif isinstance(node.target, (ast.Tuple, ast.List)):
                for element in node.target.elts:
                    self._bind(element, origin)
        self.generic_visit(node)

    @staticmethod
    def _safe_loader(node):
        for keyword in node.keywords:
            if keyword.arg != "Loader":
                continue
            value = keyword.value
            if isinstance(value, ast.Name) and value.id in ("SafeLoader", "CSafeLoader"):
                return True
            if isinstance(value, ast.Attribute) and value.attr in ("SafeLoader", "CSafeLoader"):
                return True
        return False

    def visit_Call(self, node):
        name = _dotted(node.func) or ""
        last = name.rsplit(".", 1)[-1]
        first = node.args[0] if node.args else None
        any_argument = self._origin(first) if first is not None else None
        if any_argument is None:
            for argument in node.args[1:]:
                any_argument = self._origin(argument)
                if any_argument:
                    break
        if any_argument is None:
            for keyword in node.keywords:
                any_argument = self._origin(keyword.value)
                if any_argument:
                    break

        if last in ("execute", "executemany") and first is not None:
            origin = self._origin(first)
            if origin:
                self._add(node, "sql_injection", origin, sink=name or last)

        if name in ("os.system", "os.popen") and any_argument:
            self._add(node, "command_injection", any_argument, sink=name)

        if name.startswith("subprocess."):
            shell = any(keyword.arg == "shell" and isinstance(keyword.value, ast.Constant)
                        and keyword.value.value is True for keyword in node.keywords)
            # A command built by string concatenation, an f-string or format() is the
            # shape that carries an injection. A bare name holding a list is the safe
            # form, and flagging it was a false positive on the first real tree this
            # was pointed at: `subprocess.Popen(command, env=...)` with a list.
            origin = self._origin(first) if first is not None else None
            if origin and _is_string_build(first):
                self._add(node, "command_injection", origin, sink=name)
            elif origin:
                # A list argument keeps the shell out of it, so this is not shell
                # injection; the value is still an argument the caller chose.
                self._add(node, "argument_injection", origin, sink=name)
            elif shell:
                self._add(node, "command_injection", origin, sink=name)

        if last == "open" and first is not None:
            origin = self._origin(first)
            if origin:
                self._add(node, "path_traversal", origin, sink=name or last)

        if last in ("eval", "exec") and any_argument:
            self._add(node, "code_injection", any_argument, sink=name or last)

        if name in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load") and any_argument:
            self._add(node, "insecure_deserialisation", any_argument, sink=name)

        if name in ("yaml.load", "yaml.unsafe_load") and not self._safe_loader(node):
            self._add(node, "insecure_deserialisation", self._origin(first),
                      basis="unsafe_api" if self._origin(first) is None else None,
                      sink=name)

        if name.startswith("requests.") and first is not None:
            origin = self._origin(first)
            if origin:
                self._add(node, "ssrf", origin, sink=name)

        self.generic_visit(node)


def analyze_source(source, filename):
    """Every finding in one file, and whether it could be read at all."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError) as error:
        return [], "%s: %s" % (type(error).__name__, str(error).split("\n")[0][:120])
    analyzer = _Analyzer(source, filename)
    try:
        analyzer.visit(tree)
    except RecursionError as error:
        return analyzer.findings, "RecursionError: %s" % str(error)[:120]
    return analyzer.findings, ""


def _python_files(root):
    """Every .py file under a directory, in a stable order, skipping vendor trees."""
    out = []
    for folder, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            if name.endswith(".py"):
                out.append(os.path.join(folder, name))
    return out


def scan(path, max_file_bytes=MAX_FILE_BYTES):
    """Read every file in scope and return findings with the coverage that produced them."""
    findings = []
    unreadable = []
    unparsed = []
    if os.path.isdir(path):
        files = _python_files(path)
        root = path
    elif os.path.isfile(path):
        files = [path]
        root = os.path.dirname(os.path.abspath(path)) or "."
    else:
        return None

    read = 0
    for target in files:
        name = os.path.relpath(target, root).replace(os.sep, "/")
        try:
            size = os.path.getsize(target)
        except OSError as error:
            unreadable.append({"file": name, "reason": "stat failed: %s" % error.strerror})
            continue
        if size > max_file_bytes:
            unreadable.append({"file": name,
                               "reason": "larger than the %d-byte cap" % max_file_bytes})
            continue
        try:
            with open(target, "rb") as handle:
                raw = handle.read(max_file_bytes + 1)
        except OSError as error:
            unreadable.append({"file": name, "reason": "read failed: %s" % error.strerror})
            continue
        try:
            # `utf-8-sig` strips a byte-order mark. Python's own tokenizer drops one
            # when it reads a file, so a source file with a BOM runs and parses; a
            # plain utf-8 decode left the mark in the text and `ast.parse` refused the
            # file. That turned the largest module in the first tree this was pointed
            # at into an unparsed file rather than an analysed one.
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            unreadable.append({"file": name, "reason": "not UTF-8 text"})
            continue
        read += 1
        found, problem = analyze_source(text, name)
        if problem:
            unparsed.append({"file": name, "reason": problem})
        for item in found:
            item["file_sha256"] = hashlib.sha256(raw).hexdigest()[:16]
            findings.append(item)

    findings.sort(key=lambda item: (item["file"], item["line"], item["column"], item["rule"]))
    return {
        "root": root,
        "files": len(files),
        "read": read,
        "findings": findings,
        "unreadable": unreadable,
        "unparsed": unparsed,
    }


def build_report(path, max_file_bytes=MAX_FILE_BYTES, limit=MAX_FINDINGS):
    """The envelope a caller reads: the flows, the leads, and what was not read."""
    result = scan(path, max_file_bytes)
    if result is None:
        return _contract.not_checked(
            tool="taint_flow", target=path,
            reason="no such file or directory", check="read")
    findings = result["findings"]
    flows = [item for item in findings if item["basis"] == "source"]
    leads = [item for item in findings if item["basis"] == "name"]
    unsafe = [item for item in findings if item["basis"] == "unsafe_api"]
    shown = findings[:limit]
    diagnostics = [
        {"check": "parse", "file": item["file"], "message": item["reason"]}
        for item in result["unparsed"]
    ] + [
        {"check": "read", "file": item["file"], "message": item["reason"]}
        for item in result["unreadable"]
    ]
    note = "%d flow(s), %d name-only lead(s), %d unsafe call(s) without a flow, in %d of %d file(s)" % (
        len(flows), len(leads), len(unsafe), result["read"], result["files"])
    if result["unparsed"] or result["unreadable"]:
        note += "; %d file(s) could not be read or parsed" % (
            len(result["unparsed"]) + len(result["unreadable"]))
    if len(findings) > len(shown):
        note += "; %d finding(s) beyond the report limit" % (len(findings) - len(shown))
    return _contract.report(
        tool="taint_flow",
        target=path,
        status="completed",
        summary=_contract.summary_line(path, findings, results_note=note,
                                       diagnostics=diagnostics),
        findings=shown,
        results={
            "root": result["root"],
            "files_in_scope": result["files"],
            "files_read": result["read"],
            "flows": len(flows),
            "name_only_leads": len(leads),
            "unsafe_calls_without_a_flow": len(unsafe),
            "unparsed": result["unparsed"],
            "unreadable": result["unreadable"],
            "sanitiser_model": ["int", "float", "bool"],
            "reported": len(shown),
        },
        diagnostics=diagnostics,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Follow a value from a source to a sink in Python source.")
    parser.add_argument("path", nargs="?", help="a .py file or a directory to walk")
    parser.add_argument("--max-file-bytes", type=int, default=MAX_FILE_BYTES,
                        help="skip files larger than this (default %d)" % MAX_FILE_BYTES)
    parser.add_argument("--limit", type=int, default=MAX_FINDINGS,
                        help="most findings to print (default %d)" % MAX_FINDINGS)
    args = parser.parse_args(argv)
    if not args.path:
        parser.print_usage(sys.stderr)
        print("taint_flow needs a path: a .py file or a directory of them", file=sys.stderr)
        return 2
    payload = build_report(args.path, max_file_bytes=args.max_file_bytes, limit=args.limit)
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    return 0 if payload.get("status") == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
