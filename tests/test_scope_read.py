# -*- coding: utf-8 -*-
"""The scope reader reads, and its silences are checks that fired.

The defect it exists for: a program's policy asked for a header on every request,
nothing read the policy, and a hunt went out without it. So the tests that matter
here are two-sided - a policy that states a rate must come back stated, or the
"not stated" answer is a pattern that never fired rather than a fact about the text.
"""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "data", "scripts"))

import scope_read  # noqa: E402

PAGE_ONE = {
    "data": [
        {"attributes": {"asset_identifier": "example.com", "asset_type": "URL",
                        "eligible_for_submission": True}},
        {"attributes": {"asset_identifier": "*.example.net", "asset_type": "WILDCARD",
                        "eligible_for_submission": True}},
        {"attributes": {"asset_identifier": "Example App  ", "asset_type": "OTHER",
                        "eligible_for_submission": False}},
    ],
    "links": {"next": "/v1/hackers/programs/example/structured_scopes?page%5Bnumber%5D=2"},
}
PAGE_TWO = {
    "data": [
        {"attributes": {"asset_identifier": "*.example.net", "asset_type": "URL",
                        "eligible_for_submission": True}},
    ],
    "links": {"next": None},
}

POLICY_WITH_EVERYTHING = """
Test accounts
- Your test account must include the phrase "sectest" in the username.
- Where applicable, use the following header: X-Bug-Bounty: HackerOne-<username>.
- Vulnerabilities from automated scanners without additional analysis are out of scope.
- Rate limit: 5 requests per second. Exceeding it will get you blocked.
"""

POLICY_WITH_NONE = """
Test accounts
- Test accounts you own may be used.
- Reports must include reproduction steps.
"""


def _write(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return str(path)


def test_the_scope_is_counted_from_the_pages_and_the_tail_is_named(tmp_path):
    one = _write(tmp_path, "p1.json", PAGE_ONE)
    two = _write(tmp_path, "p2.json", PAGE_TWO)
    scope = scope_read.summarise(scope_read.load_pages([one, two]))
    assert scope["pages_read"] == 2
    assert scope["assets_returned"] == 4
    assert scope["eligible"] == 3
    assert scope["by_type_all"] == {"OTHER": 1, "URL": 2, "WILDCARD": 1}
    assert scope["by_type_eligible"] == {"URL": 2, "WILDCARD": 1}
    assert scope["next_link"] is None, "the last page has no next link and the summary must say so"


def test_a_capped_page_is_a_gap_not_a_total(tmp_path):
    one = _write(tmp_path, "p1.json", PAGE_ONE)
    scope = scope_read.summarise(scope_read.load_pages([one]))
    assert scope["next_link"], "a page with a next link must never read as the whole set"


def test_identifiers_that_would_become_a_different_name_are_flagged():
    found = scope_read.quirks(scope_read.assets_of([PAGE_ONE, PAGE_TWO]))
    kinds = {(row["asset"], row["quirk"]) for row in found}
    assert ("Example App  ", "leading or trailing whitespace") in kinds
    assert ("*.example.net", "the same identifier is listed under more than one asset type") in kinds
    assert all("no scheme" not in row["quirk"] for row in found), (
        "a bare hostname is the normal shape of a URL asset and must not be flagged")


def test_a_stated_rate_comes_back_stated():
    """The control: if this failed, every 'not stated' would be a pattern that never fired."""
    rules = scope_read.traffic_rules(POLICY_WITH_EVERYTHING)
    assert rules["rate"]["stated"] is True
    assert "5 requests per second" in rules["rate"]["quote"]


def test_an_absent_rate_is_reported_with_the_terms_that_were_searched():
    rules = scope_read.traffic_rules(POLICY_WITH_NONE)
    assert rules["rate"]["stated"] is False
    assert rules["rate"]["terms_searched"], "an absence is only auditable with the terms beside it"


def test_the_header_the_account_phrase_and_the_scanner_rule_are_extracted():
    rules = scope_read.traffic_rules(POLICY_WITH_EVERYTHING)
    assert rules["header"]["name"] == "X-Bug-Bounty"
    assert rules["header"]["value_form"] == "HackerOne-<username>"
    assert "X-Bug-Bounty" in rules["header"]["quote"]
    assert rules["test_account_phrase"]["phrase"] == "sectest"
    assert rules["automated_scanner_exclusion"]["quote"].startswith("Vulnerabilities from automated scanners")


def test_a_policy_that_states_none_of_them_says_none_rather_than_guessing():
    rules = scope_read.traffic_rules(POLICY_WITH_NONE)
    assert rules["header"] is None
    assert rules["test_account_phrase"] is None
    assert rules["automated_scanner_exclusion"] is None


def test_the_tool_makes_no_network_request_and_imports_nothing_that_could():
    source = open(os.path.join(ROOT, "data", "scripts", "scope_read.py"), encoding="utf-8").read()
    for module in ("import socket", "import urllib", "import requests", "http.client", "urlopen"):
        assert module not in source, "a reader of saved files must not be able to reach the network"


def test_the_cli_refuses_to_run_without_the_policy(tmp_path):
    one = _write(tmp_path, "p1.json", PAGE_ONE)
    with pytest.raises(SystemExit) as raised:
        scope_read.main(["--scopes", one])
    assert raised.value.code == 2, "no policy means no traffic rules, which is a usage error"


def test_the_artefact_records_the_hash_of_every_input(tmp_path):
    one = _write(tmp_path, "p1.json", PAGE_ONE)
    policy = _write(tmp_path, "policy.txt", POLICY_WITH_EVERYTHING)
    artefact = scope_read.read([one], policy_path=policy, program="example")
    assert [row["file"] for row in artefact["inputs"]] == [one, policy]
    assert all(len(row["sha256"]) == 64 for row in artefact["inputs"])
    assert artefact["program"] == "example"


def test_it_works_with_the_network_blocked(tmp_path, monkeypatch):
    """The classification is by behaviour, with a test: scope_read is a local reader.

    If it were a discovery source it would need the allowlist and a token that never
    reaches a log; if it were a target tool it would need the program header. It is
    neither, and this proves it: with every socket refused, it still reads the saved
    scope pages and policy and produces the artefact.
    """
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("scope_read tried to open a socket: it is not a local reader after all")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)

    one = _write(tmp_path, "p1.json", PAGE_ONE)
    policy = _write(tmp_path, "policy.txt", POLICY_WITH_EVERYTHING)
    artefact = scope_read.read([one], policy_path=policy, program="example")

    assert artefact["scope"]["assets_returned"] == 3
    assert artefact["traffic_rules"]["header"]["name"] == "X-Bug-Bounty"


def test_its_classification_slot_is_a_slot_not_an_exception():
    """A new tool needs a classification, not an exemption.

    The recon source map names it with a reason like every other not-for-a-target tool,
    and the reason is the behaviour the network-block test above proves.
    """
    sys.path.insert(0, ROOT)
    from engine.sources import whattotest

    slots = [entry for entry in whattotest.NOT_FOR_A_TARGET
             if "scope_read" in (entry.get("ids") or ())]
    assert len(slots) == 1, "scope_read is in %d slots, expected exactly one" % len(slots)
    assert slots[0]["capability"] == "scope_reading"
    assert "saved" in slots[0]["why_not"] and "not a host" in slots[0]["why_not"]


def test_a_connection_attempt_under_the_same_lock_fails(monkeypatch):
    """The breaking face of the network-block test.

    Reading a page with sockets refused proves the reader does not need the network; it
    does not prove the refusal works. This shows the lock doing something: an actual
    connection attempt under it fails.
    """
    import socket

    def refuse(*args, **kwargs):
        raise OSError("blocked by the test")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", 9), timeout=1)
