# CATEGORY: Build
"""Lint a local source tree you maintain for likely secrets and risky calls.

Reports likely literal credentials and private-key headers by rule and
location, and never includes the matched value or a source excerpt. The
Python-only AST rules flag direct eval and exec, pickle.loads, common
subprocess shell calls, and inline string concatenation beginning with a SQL
keyword in .execute / .executemany. Give it a local advisory snapshot with
--advisories to match exact dependency versions.

No dataflow and no cross-file resolution: a warning is not proof of a
vulnerability and no warning is not proof of safety. Binary files, symlinks,
generated and vendor directories, and unsupported extensions are skipped and
the report says so. Nothing is executed, uploaded or sent anywhere.
"""
import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()


MAX_FILES = 10_000
MAX_BYTES = 60 * 1024 * 1024
PER_FILE = 1024 * 1024
MAX_REPORT_ROWS = 3_000
SKIP_DIRS = frozenset({'.git', '.hg', '.svn', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', 'vendor'})
TEXT_SUFFIXES = frozenset({'.py', '.json', '.toml', '.ini', '.cfg', '.yaml', '.yml', '.env', '.txt', '.pem', '.key'})
SECRET_NAME = r'(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?token)'
CREDENTIAL_NAME = re.compile(r'(?:^|[_-])' + SECRET_NAME + r'$', re.I)
CREDENTIAL_LINE = re.compile(r'''^\s*["']?(?:[a-z0-9_]+[_-])?''' + SECRET_NAME + r'''["']?\s*[:=]\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s#;,]+))''', re.I)
KEY_HEADER = re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----')
PIN_LINE = re.compile(r'^([a-zA-Z0-9][a-zA-Z0-9_.-]*)\s*==\s*([a-zA-Z0-9][a-zA-Z0-9.!+_-]*)\s*(?:#.*)?$')
PIN_MANIFEST = re.compile(r'^requirements(?:[-_][a-zA-Z0-9_.-]+)?\.txt$')
SQL_START = re.compile(r'^\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|ALTER|DROP|REPLACE)\b', re.I)
SUBPROCESS_CALLS = frozenset('run call check_call check_output Popen getoutput getstatusoutput'.split())


def likely_literal(value):
    value = value.strip()
    return len(value) >= 8 and not re.match(
        r'^(?:\$|<|\{|%(?:\(|s)|__|example|dummy|placeholder|changeme|replace_me|your[_ -]|redacted)', value, re.I
    )


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return f'{prefix}.{node.attr}' if prefix else node.attr
    return ''


def python_checks(text, add):
    try:
        parsed = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return False
    aliases = {}
    for node in ast.walk(parsed):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split('.')[0]] = alias.name if alias.asname else alias.name.split('.')[0]
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f'{node.module}.{alias.name}'

    for node in ast.walk(parsed):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(CREDENTIAL_NAME.search(dotted(t).rsplit('.', 1)[-1]) for t in targets) and likely_literal(node.value.value):
                add('literal-credential-assignment', node.lineno)
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        head, sep, suffix = name.partition('.')
        qualified = aliases.get(head, head) + sep + suffix
        if qualified in ('eval', 'builtins.eval'):
            add('python-eval', node.lineno)
        elif qualified in ('exec', 'builtins.exec'):
            add('python-exec', node.lineno)
        elif qualified in ('pickle.loads', '_pickle.loads'):
            add('python-pickle-loads', node.lineno)
        elif qualified.startswith('subprocess.') and qualified.split('.', 1)[1] in SUBPROCESS_CALLS and (
            qualified in ('subprocess.getoutput', 'subprocess.getstatusoutput') or any(
                kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
        ):
            add('python-subprocess-shell', node.lineno)
        if isinstance(node.func, ast.Attribute) and node.func.attr in ('execute', 'executemany') and node.args:
            query = node.args[0]
            left = query
            while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
                left = left.left
            if left is not query and isinstance(left, ast.Constant) and isinstance(left.value, str) and SQL_START.match(left.value):
                add('python-sql-string-concat', node.lineno)
    return True


def normalize_name(ecosystem, name):
    return re.sub(r'[-_.]+', '-', name).lower() if ecosystem == 'pypi' else name


def load_advisories(path):
    if path is None:
        return {}
    if path.is_symlink() or not path.is_file() or path.stat().st_size > PER_FILE:
        raise ValueError('expected a regular advisory JSON file of at most 1 MiB')
    try:
        entries = json.loads(path.read_bytes())
    except (ValueError, RecursionError) as error:
        raise ValueError('invalid advisory JSON') from error
    if not isinstance(entries, list) or len(entries) > 10000:
        raise ValueError('expected up to 10,000 advisory entries in a JSON array')
    index = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {'ecosystem', 'name', 'version', 'id'}:
            raise ValueError('each advisory must contain exactly ecosystem, name, version, id')
        if not all(isinstance(v, str) and 0 < len(v) <= 200 for v in entry.values()):
            raise ValueError('advisory fields must be short nonempty strings')
        eco, name, version, identifier = (entry[k] for k in ('ecosystem', 'name', 'version', 'id'))
        if eco not in ('pypi', 'npm') or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', identifier):
            raise ValueError('unsupported ecosystem or invalid advisory ID')
        index.setdefault((eco, normalize_name(eco, name), version), set()).add(identifier)
    return index


def pins(filename, text):
    if PIN_MANIFEST.fullmatch(filename):
        for line_no, line in enumerate(text.splitlines(), 1):
            match = PIN_LINE.fullmatch(line.strip())
            if match:
                yield 'pypi', match[1], match[2], line_no
    elif filename == 'package-lock.json':
        parsed = json.loads(text)
        if not isinstance(parsed, dict) or not isinstance(parsed.get('packages'), dict):
            raise ValueError('expected npm package-lock v2/v3 with a packages object')
        for path, row in parsed['packages'].items():
            if 'node_modules/' not in path or not isinstance(row, dict):
                continue
            inferred = path.rsplit('node_modules/', 1)[-1]
            name = row.get('name', inferred)
            version = row.get('version')
            if isinstance(name, str) and name and isinstance(version, str) and version:
                yield 'npm', name, version, None


def source(root, advisory_path):
    if root.is_symlink() or not root.is_dir():
        raise ValueError('source path must be a regular directory')
    index = load_advisories(advisory_path)
    findings, manifest_files, skipped = [], [], []
    processed, total, truncated = 0, 0, False

    def note_skip(path, reason):
        nonlocal truncated
        if len(skipped) < MAX_REPORT_ROWS:
            skipped.append({'file': path, 'reason': reason})
        else:
            truncated = True

    def walk_error(error):
        path = os.path.relpath(error.filename, root) if error.filename else '.'
        note_skip(path, 'directory_read_error')

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        dirs[:] = sorted(n for n in dirs if n not in SKIP_DIRS and not os.path.islink(os.path.join(directory, n)))
        for name in sorted(names):
            if name in ('.env.example', '.env.sample'):
                continue
            if PurePosixPath(name).suffix.lower() not in TEXT_SUFFIXES and name != '.env' and not name.startswith('.env.'):
                continue
            if processed >= MAX_FILES or total >= MAX_BYTES:
                truncated = True
                break
            processed += 1
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            try:
                if path.is_symlink() or not path.is_file():
                    note_skip(relative, 'symlink_or_non_regular_file')
                    continue
                with path.open('rb') as handle:
                    data = handle.read(min(PER_FILE, MAX_BYTES - total) + 1)
                total += len(data)
                if len(data) > PER_FILE:
                    note_skip(relative, 'file_too_large')
                    continue
                if total > MAX_BYTES:
                    note_skip(relative, 'byte_budget_exceeded')
                    truncated = True
                    break
                text = data.decode('utf-8-sig')
                if '\x00' in text:
                    note_skip(relative, 'contains_binary_bytes')
                    continue
            except (OSError, UnicodeError):
                note_skip(relative, 'unreadable_or_not_utf8')
                continue
            del data
            seen = set()

            def add(rule, line=None, **context):
                nonlocal truncated
                key = (rule, line, tuple(sorted(context.items())))
                if key in seen:
                    return
                if len(findings) >= MAX_REPORT_ROWS:
                    truncated = True
                    return
                seen.add(key)
                findings.append(dict(file=relative, line=line, rule=rule, **context))

            if name.endswith('.py') and not python_checks(text, add):
                note_skip(relative, 'python_parse_failed')
            for line_no, line in enumerate(text.splitlines(), 1):
                if KEY_HEADER.search(line):
                    add('private-key-header', line_no)
                match = CREDENTIAL_LINE.match(line) if not name.endswith('.py') else None
                if match and likely_literal(next(value for value in match.groups() if value is not None)):
                    add('literal-credential-assignment', line_no)
            if PIN_MANIFEST.fullmatch(name) or name == 'package-lock.json':
                try:
                    matched = count = 0
                    for eco, pkg, version, line_no in pins(name, text):
                        count += 1
                        for identifier in sorted(index.get((eco, normalize_name(eco, pkg), version), ())):
                            matched += 1
                            add('offline-advisory-exact-match', line_no, advisory=identifier, ecosystem=eco)
                    manifest_files.append(dict(file=relative, exact_versions_read=count, advisory_matches=matched))
                except (ValueError, RecursionError):
                    note_skip(relative, 'dependency_manifest_parse_failed')
        if processed >= MAX_FILES or total >= MAX_BYTES:
            truncated = True
            break
    return dict(
        advisory_mode='exact-versions-only' if advisory_path is not None else 'no-advisory-list-supplied',
        files_considered=processed, findings=findings, dependency_manifests=manifest_files,
        skipped=skipped, truncated=truncated,
    )


RULES = {
    # rule: (title, severity, why, fix)
    'literal-credential-assignment': (
        "Literal credential assigned in source", "high",
        "A credential in the tree is a credential in every clone, fork and backup.",
        "Move it to the environment or a secret store, and rotate it."),
    'private-key-header': (
        "Private key committed to the tree", "critical",
        "A private key in the tree is the identity it belongs to, for anyone who "
        "can read the repository.",
        "Rotate the key, and load it from a secret store."),
    'python-eval': (
        "eval() on a value the file does not control", "medium",
        "eval runs whatever the string holds, with the tool's own privileges.",
        "Parse the data instead of evaluating it."),
    'python-exec': (
        "exec() on a value the file does not control", "medium",
        "exec runs whatever the string holds, with the tool's own privileges.",
        "Remove it, or parse the data instead."),
    'python-pickle-loads': (
        "pickle.loads on untrusted bytes", "high",
        "Unpickling runs code: the payload chooses what executes.",
        "Use JSON or another data-only format."),
    'python-subprocess-shell': (
        "subprocess with shell=True", "medium",
        "A shell re-parses the string, so a value that reaches it is a command.",
        "Pass an argument list with shell=False."),
    'python-sql-string-concat': (
        "SQL built by string concatenation", "high",
        "Concatenation is how a value becomes a statement.",
        "Use a parameterised query."),
    'offline-advisory-exact-match': (
        "Dependency at a version an advisory names", "medium",
        "The version in the manifest is one an advisory lists as affected.",
        "Upgrade past the affected version."),
}


def as_findings(raw, root):
    """The audit's rows are {file, line, rule}: give them a title and a severity."""
    out = []
    for item in raw:
        rule = str(item.get('rule') or 'finding')
        title, severity, why, fix = RULES.get(
            rule, (rule.replace('-', ' ').capitalize(), "low",
                   "The rule names a pattern worth a look.", ""))
        where = "%s:%s" % (item.get('file'), item.get('line') or '?')
        context = ", ".join("%s=%s" % (key, value) for key, value in sorted(item.items())
                            if key not in ('file', 'line', 'rule'))
        finding = _contract.finding(
            title="%s (%s)" % (title, where),
            severity=severity,
            kind=rule,
            detail="%s%s" % (where, (": " + context) if context else ""),
            checked="read %s under %s and matched the %s rule" % (where, root, rule),
            evidence_items=[_contract.evidence("source", where, context or rule)],
            why_it_matters=why,
            remediation=fix,
        )
        # The row's own fields stay on the finding: they are what the audit
        # reports, and a caller reading file/line/rule keeps working.
        finding["file"] = item.get('file')
        finding["line"] = item.get('line')
        finding["rule"] = rule
        for key, value in item.items():
            if key not in ('file', 'line', 'rule'):
                finding.setdefault(key, value)
        out.append(finding)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', type=Path, help='a local source directory you maintain')
    parser.add_argument('--advisories', type=Path,
                        help='optional local JSON list of exact affected versions')
    args = parser.parse_args()
    try:
        report = source(args.path, args.advisories)
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError, OverflowError) as failure:
        # The failure went to stderr with exit 2 and no JSON, so the engine had
        # nothing to read but a message.
        print(json.dumps(_contract.not_checked(
            tool="source_tree_audit", target=str(args.path),
            reason="the audit stopped: %s" % failure, check="scan"), indent=2))
        return 1
    findings = as_findings(report["findings"], args.path)
    payload = _contract.report(
        tool="source_tree_audit",
        target=str(args.path),
        status="completed",
        summary=("%s: %d file(s) read, %d finding(s), %d skipped."
                 % (args.path, report["files_considered"], len(findings),
                    len(report["skipped"]))),
        findings=findings,
        results={"files_considered": report["files_considered"],
                 "advisory_mode": report["advisory_mode"],
                 "dependency_manifests": report["dependency_manifests"],
                 "skipped": report["skipped"],
                 "truncated": report["truncated"]},
        diagnostics=[{"check": "skipped",
                      "message": "%s: %s" % (item.get("file"), item.get("reason"))}
                     for item in report["skipped"][:20]],
        extra={"version": "1.0.0",
               # The audit's own top-level fields, unchanged: advisory_mode says
               # whether a coverage claim is even possible.
               "advisory_mode": report["advisory_mode"],
               "files_considered": report["files_considered"],
               "dependency_manifests": report["dependency_manifests"],
               "skipped": report["skipped"],
               "truncated": report["truncated"]},
    )
    print(json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
