# -*- coding: utf-8 -*-
"""The vendored wordlists are present, match their record, and their consumers read them.

A list in a directory proves nothing; each test here drives the tool that is supposed
to read the list, through its own default, and checks that the list is what it read.
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORDLISTS = ROOT / "data" / "wordlists"
SCRIPTS = ROOT / "data" / "scripts"

# Measured from the files themselves; SOURCES.md records the same numbers.
RECORD = {
    "raft-medium-directories.txt": {
        "bytes": 250427,
        "lines": 29999,
        "sha256": "a9626959f818d9e198259665c5a88053b7b061c538f46da215d172bcba305fe9",
        "upstream_commit": "3075205c4515516f99ce22eddb2271a2ff4dd609",
    },
    "jwt.secrets.list": {
        "bytes": 1231757,
        "lines": 103979,
        "sha256": "d9aaae732134c7603189e7f4745ab806efaa12863c9da1c6523fe7d1424306c0",
        "upstream_commit": "99e2360ba3357d5d2ddac1f054f003945e82b9bc",
    },
}


def load_script(name):
    path = SCRIPTS / (name + ".py")
    spec = importlib.util.spec_from_file_location("wordlist_test_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("filename", sorted(RECORD))
def test_the_file_matches_its_record(filename):
    path = WORDLISTS / filename
    assert path.is_file(), "%s is missing; the consumer's default points at nothing" % filename
    blob = path.read_bytes()
    record = RECORD[filename]
    assert len(blob) == record["bytes"]
    assert blob.count(b"\n") == record["lines"]
    assert hashlib.sha256(blob).hexdigest() == record["sha256"]


@pytest.mark.parametrize("filename", sorted(RECORD))
def test_the_record_names_the_upstream_commit(filename):
    text = (WORDLISTS / "SOURCES.md").read_text(encoding="utf-8")
    assert RECORD[filename]["upstream_commit"] in text, (
        "SOURCES.md must name the pinned commit for %s" % filename
    )
    assert RECORD[filename]["sha256"] in text


def _hs256(secret, payload=None):
    def enc(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    header = enc(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = enc(json.dumps(payload or {"sub": "wordlist-test"}, separators=(",", ":")).encode())
    signing_input = header + b"." + body
    signature = enc(hmac.new(secret.encode(), signing_input, hashlib.sha256).digest())
    return (signing_input + b"." + signature).decode()


def test_jwt_forge_reads_the_vendored_list_by_default():
    jwt_forge = load_script("jwt_forge")
    assert pathlib.Path(jwt_forge.DEFAULT_WORDLIST) == WORDLISTS / "jwt.secrets.list"

    entries = [line.strip() for line in
               (WORDLISTS / "jwt.secrets.list").read_text(encoding="utf-8").splitlines()
               if line.strip()]
    # A secret that exists in the list, deep enough that finding it means the list
    # was actually read rather than a lucky first line.
    secret = entries[500]
    token = _hs256(secret)

    assert jwt_forge.brute_force_secret(token, jwt_forge.DEFAULT_WORDLIST) == secret


def test_jwt_forge_reports_an_unreadable_list_rather_than_no_weak_secret(tmp_path):
    jwt_forge = load_script("jwt_forge")
    missing = tmp_path / "absent.list"
    with pytest.raises(jwt_forge.WordlistUnreadable):
        jwt_forge.brute_force_secret(_hs256("x"), str(missing))


def test_the_api_fuzzer_reads_the_vendored_list_by_default(monkeypatch):
    fuzzer = load_script("rest_api_fuzzer_endpoint_discovery_metho")
    assert pathlib.Path(fuzzer.DEFAULT_WORDLIST) == WORDLISTS / "raft-medium-directories.txt"

    seen = {}

    def fake_run_requests(prepared, **kwargs):
        seen["prepared"] = len(prepared)
        return {"attempts": []}

    monkeypatch.setattr(fuzzer.replay, "run_requests", fake_run_requests)
    monkeypatch.setattr(sys, "argv", ["fuzzer", "https://example.invalid/"])

    try:
        fuzzer.main()
    except SystemExit:
        pass

    # Every non-empty line of the vendored list became a request.
    assert seen.get("prepared") == RECORD["raft-medium-directories.txt"]["lines"]
