#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Preflight: can this interpreter import every third-party module the tools use?

requirements.txt is the declaration; this is the check that the environment
actually satisfies it. Run it where the app runs, including a deploy preview, so
a package that is declared but not installed shows up before a scan finds it:

    python scripts/check_deps.py            # human-readable
    python scripts/check_deps.py --check    # exit 1 when something is missing
    python scripts/check_deps.py --json     # machine-readable

The runner gives a tool subprocess the same import path this interpreter has,
so a module that imports here is a module a tool can import.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE_DIR, "scripts"))

import audit_imports  # noqa: E402


def check():
    report = audit_imports.audit()
    modules = sorted(report["third_party_modules"])
    missing = []
    present = []
    for module in modules:
        try:
            spec = importlib.util.find_spec(module)
        except Exception as exc:  # noqa: BLE001 - a broken package is a missing one
            missing.append({"module": module, "reason": str(exc)})
            continue
        if spec is None:
            missing.append({"module": module, "reason": "not importable"})
        else:
            present.append(module)
    return {
        "modules": modules,
        "present": present,
        "missing": missing,
        "undeclared": report["missing"],
    }


def main():
    parser = argparse.ArgumentParser(description="Check the third-party imports resolve.")
    parser.add_argument("--check", action="store_true", help="exit 1 when a module is missing")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    result = check()
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print("interpreter: %s" % sys.executable)
        print("third-party modules the tools import: %d" % len(result["modules"]))
        print("importable here: %d" % len(result["present"]))
        for item in result["missing"]:
            print("MISSING %-16s %s" % (item["module"], item["reason"]))
        for item in result["undeclared"]:
            print("UNDECLARED %-13s %s" % (item["module"], item["reason"]))
        if not result["missing"] and not result["undeclared"]:
            print("all declared and importable")
    if args.check and (result["missing"] or result["undeclared"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
