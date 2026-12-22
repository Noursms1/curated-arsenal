#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Import audit: every third-party import must be covered by requirements.txt.

The crtsh tool died on a missing certifi because requirements.txt only listed
Flask, gunicorn and requests. This script is how that class of failure gets
caught before a deploy: it parses every Python file in the project, sorts the
imports into standard library and third-party, maps each third-party module to
the distribution that provides it, and compares that set against the pins in
requirements.txt.

    python scripts/audit_imports.py            # human-readable report
    python scripts/audit_imports.py --check    # exit 1 when something is missing
    python scripts/audit_imports.py --json     # machine-readable
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIREMENTS = os.path.join(BASE_DIR, "requirements.txt")
DEV_REQUIREMENTS = os.path.join(BASE_DIR, "requirements-dev.txt")
SCAN_DIRS = ("data/scripts", "engine", "tests")
SCAN_FILES = ("app.py", "build_arsenal.py")

# module name -> distribution that provides it
MODULE_TO_DISTRIBUTION = {
    "requests": ["requests"],
    "markdown": ["markdown"],
    "urllib3": ["urllib3"],
    "certifi": ["certifi"],
    "dns": ["dnspython"],
    "bs4": ["beautifulsoup4"],
    "soupsieve": ["beautifulsoup4"],
    "pefile": ["pefile"],
    "jwt": ["PyJWT"],
    "yara": ["yara-python"],
    "zxcvbn": ["zxcvbn"],
    "oletools": ["oletools"],
    "olefile": ["oletools"],
    "dotenv": ["python-dotenv"],
    "cryptography": ["cryptography"],
    "eth_utils": ["eth-utils"],
    "eth_hash": ["eth-hash[pycryptodome]"],
    "boto3": ["boto3"],
    "botocore": ["botocore"],
    "azure": ["azure-core", "azure-storage-blob"],
    "flask": ["Flask"],
    "werkzeug": ["Flask"],
    "jinja2": ["Flask"],
    "pytest": ["pytest"],
}

# Packages that import cleanly but fail later without a second package.
RUNTIME_COMPANIONS = {
    "eth-utils": ["eth-hash[pycryptodome]"],
}

_DIST_SPLIT = re.compile(r"[<>=!~\[; ]")


def distribution_name(line):
    """'Flask>=3.0.0,<4' -> 'Flask'; 'eth-hash[pycryptodome]>=0.5' -> 'eth-hash[pycryptodome]'."""
    text = line.split("#", 1)[0].strip()
    if not text or text.startswith("-"):
        return None
    match = re.match(r"^([A-Za-z0-9._-]+)(\[[^\]]+\])?", text)
    if not match:
        return None
    extras = match.group(2) or ""
    return match.group(1) + extras


def declared_distributions(*paths):
    """Distributions declared by requirements files (runtime and dev)."""
    declared = set()
    for path in paths or (REQUIREMENTS, DEV_REQUIREMENTS):
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                name = distribution_name(line)
                if name:
                    declared.add(name.lower())
    return declared


def iter_python_files():
    for directory in SCAN_DIRS:
        root = os.path.join(BASE_DIR, directory)
        for current, _dirs, files in os.walk(root):
            for name in sorted(files):
                if name.endswith(".py"):
                    yield os.path.join(current, name)
    for name in SCAN_FILES:
        path = os.path.join(BASE_DIR, name)
        if os.path.isfile(path):
            yield path


def top_level_imports(path):
    """Top-level module names imported by a file, ignoring relative imports."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        source = handle.read()
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return set(), "syntax error: %s" % exc
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                continue
            if node.module:
                modules.add(node.module.split(".")[0])
    return modules, None


def audit():
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    local = {
        "engine",
        "app",
        "data",
        "scripts",
        "tool_simulator",
        "attack_chains",
        "audit_imports",
        "apply_registry",
        "conftest",
    }
    # Where a local module can be found. The list above is the packages; this is
    # the rule, and it exists because the list was wrong: five control modules in
    # scripts/ were imported by tests, were not on the list, and the audit reported
    # them as third-party packages with no distribution - which made the suite red
    # from 21a7e52 until this fix while nothing was actually wrong.
    local_dirs = [BASE_DIR, os.path.join(BASE_DIR, "scripts"),
                  os.path.join(BASE_DIR, "engine"),
                  os.path.join(BASE_DIR, "data", "scripts")]

    def is_local_module(name, importer):
        for directory in [os.path.dirname(importer)] + local_dirs:
            if os.path.isfile(os.path.join(directory, name + ".py")):
                return True
            if os.path.isdir(os.path.join(directory, name)):
                return True
        return False

    third_party = {}
    problems = []
    files = list(iter_python_files())
    for path in files:
        modules, error = top_level_imports(path)
        if error:
            problems.append({"file": os.path.relpath(path, BASE_DIR), "problem": error})
            continue
        for module in modules:
            # A leading underscore marks a shared module in data/scripts, not a
            # third-party package (_contract.py is the report shape).
            if module in stdlib or module in local or module.startswith("_"):
                continue
            if is_local_module(module, path):
                continue
            third_party.setdefault(module, set()).add(os.path.relpath(path, BASE_DIR))
    declared = declared_distributions()
    missing = []
    for module in sorted(third_party):
        distributions = MODULE_TO_DISTRIBUTION.get(module)
        if distributions is None:
            missing.append({"module": module, "distributions": [], "reason": "no mapping"})
            continue
        for distribution in distributions:
            if distribution.lower() not in declared:
                missing.append(
                    {"module": module, "distributions": [distribution], "reason": "not declared"}
                )
    runtime_gaps = []
    for distribution, companions in RUNTIME_COMPANIONS.items():
        if distribution.lower() not in declared:
            continue
        for companion in companions:
            if companion.lower() not in declared:
                runtime_gaps.append({"distribution": distribution, "needs": companion})
    return {
        "files_scanned": len(files),
        "third_party_modules": {
            module: sorted(paths) for module, paths in sorted(third_party.items())
        },
        "declared": sorted(declared),
        "missing": missing,
        "runtime_gaps": runtime_gaps,
        "problems": problems,
    }


def main():
    parser = argparse.ArgumentParser(description="Audit third-party imports.")
    parser.add_argument("--check", action="store_true", help="exit 1 on a gap")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()
    report = audit()
    if args.json:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print("files scanned: %d" % report["files_scanned"])
        print("third-party modules: %d" % len(report["third_party_modules"]))
        for module, paths in report["third_party_modules"].items():
            print("  %-12s %3d file(s)  e.g. %s" % (module, len(paths), paths[0]))
        print("declared in requirements.txt: %d" % len(report["declared"]))
        if report["missing"]:
            print("\nMISSING from requirements.txt:")
            for item in report["missing"]:
                print("  %s -> %s (%s)" % (item["module"], item["distributions"], item["reason"]))
        if report["runtime_gaps"]:
            print("\nRUNTIME COMPANION MISSING:")
            for item in report["runtime_gaps"]:
                print("  %s needs %s" % (item["distribution"], item["needs"]))
        if report["problems"]:
            print("\nPROBLEMS:")
            for item in report["problems"]:
                print("  %s: %s" % (item["file"], item["problem"]))
    ok = not report["missing"] and not report["runtime_gaps"] and not report["problems"]
    if args.check and not ok:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
