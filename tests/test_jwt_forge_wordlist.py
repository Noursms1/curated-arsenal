# -*- coding: utf-8 -*-
"""A missing wordlist is a check that did not run, not a token with no weak secret."""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SCRIPT = os.path.join(ROOT, "data", "scripts", "jwt_forge.py")


def _load():
    spec = importlib.util.spec_from_file_location("jwt_forge_mod", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_an_unreadable_wordlist_is_reported_not_swallowed():
    module = _load()
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
    try:
        module.brute_force_secret(token, "/nonexistent/wordlist.txt")
    except module.WordlistUnreadable:
        return
    raise AssertionError("an unreadable wordlist must not read as 'no weak secret'")


def test_the_run_says_the_search_did_not_run():
    import argparse
    import json

    module = _load()
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
    args = argparse.Namespace(token=token, url=None, wordlist="/nonexistent/wordlist.txt",
                              jwks=None, self_test=False)
    body = json.loads(module.run_analysis(args))
    assert body["results"]["brute_force_secret"] == "not_checked", body["results"]
    assert any("did not run" in d.get("message", "") for d in body["diagnostics"]), body
    assert "did not run" in body["summary"], body["summary"]
