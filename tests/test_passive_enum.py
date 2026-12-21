"""The passive enumerator can only do the passive thing, and its labels are held to the evidence.

The permission this tool works under is narrow: transparency, DNS, published pages,
and one request to a host's root. A tool that could be pointed at a path would break
that boundary the first time somebody typed one, so there is no flag that adds a
path and a test asserts the parser refuses one. The classifier's worst failure was
reading an identity-provider redirect as an open door, so that reading is a test.
"""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "data", "scripts"))

import passive_enum  # noqa: E402


def _res(status, headers=None, body=b""):
    return {"status": status, "headers": headers or {}, "body": body, "elapsed_ms": 1}


def test_an_identity_provider_redirect_is_a_gate_not_an_answer():
    """The first version called this 'internal-looking and answering'; that read a refusal as a finding."""
    res = _res(307, {"location": "/__gcp_iap_oauth_prompt/"})
    label, why, _title, _loc = passive_enum.classify("jira.sc-corp.net", res)
    assert label == "identity-gated"
    assert "identity provider" in why

    res = _res(302, {"location": "https://accounts.google.com/o/oauth2/v2/auth?client_id=x"})
    assert passive_enum.classify("developer-portal.sc-corp.net", res)[0] == "identity-gated"


def test_a_real_page_behind_an_internal_sounding_name_is_reported_as_answering():
    res = _res(200, {"content-type": "text/html"}, b"<html><title>Jenkins</title></html>")
    label, _why, title, _loc = passive_enum.classify("jenkins.sc-corp.net", res)
    assert label == "internal-looking and answering"
    assert title == "Jenkins"


def test_a_rate_limit_is_its_own_label_because_it_stops_the_run():
    assert passive_enum.classify("a.sc-corp.net", _res(429))[0] == "rate limited"
    assert passive_enum.classify("a.sc-corp.net", _res(200, {"retry-after": "60"}))[0] == "rate limited"


def test_a_parked_page_is_not_a_public_application():
    res = _res(200, {"content-type": "text/html"}, b"<title>This domain is for sale</title>")
    assert passive_enum.classify("a.sc-corp.net", res)[0] == "parked or default"


def test_the_tool_cannot_be_pointed_at_a_path():
    """No flag adds a path: a request to a guessed path is already an active request."""
    parser_args = passive_enum.main.__doc__ or ""
    with pytest.raises(SystemExit):
        passive_enum.main(["--domain", "example.test", "--path", "/admin"])
    for flag in ("--path", "--paths", "--url", "--probe"):
        assert flag not in passive_enum.__dict__, "%s would break the passive boundary" % flag
    assert parser_args is not None


def test_a_name_that_does_not_resolve_is_never_sent_a_request(tmp_path, monkeypatch):
    monkeypatch.setattr(passive_enum, "ct_names", lambda domain, timeout=60: (["nothing.example.test"], []))
    monkeypatch.setattr(passive_enum, "resolve", lambda name, timeout=5: ([], "gaierror: not known"))
    sent = []
    monkeypatch.setattr(passive_enum, "root_request", lambda *a, **k: sent.append(a) or _res(200))
    result = passive_enum.run("example.test", pause=0, cache=None, out=None)
    assert sent == []
    assert result["rows"][0]["classification"] == "does not resolve"


def test_relabelling_rewrites_the_reading_and_makes_no_request(tmp_path, monkeypatch):
    path = str(tmp_path / "case.json")
    case = {
        "rows": [
            {"name": "jira.example.test", "status": 307, "location": "/__gcp_iap_oauth_prompt/",
             "classification": "internal-looking and answering", "requests": 1},
            {"name": "nothing.example.test", "classification": "does not resolve", "addresses": []},
        ]
    }
    json.dump(case, open(path, "w"))

    def explode(*_a, **_k):
        raise AssertionError("relabelling must not send a request")

    monkeypatch.setattr(passive_enum, "root_request", explode)
    changed = passive_enum.relabel(path)
    assert changed == [{"name": "jira.example.test", "was": "internal-looking and answering", "now": "identity-gated"}]
    after = json.load(open(path))
    assert after["rows"][0]["classification"] == "identity-gated"
    assert after["relabelled"]["requests_sent"] == 0


def test_the_three_gates_are_one_named_class_and_each_keeps_its_own_label():
    """An identity provider, a client certificate and a login all mean the same thing."""
    iap = passive_enum.classify("jira.example.test", _res(307, {"location": "/__gcp_iap_oauth_prompt/"}))
    mtls = passive_enum.classify("fleetdm-proxy.example.test", _res(400, {"body": b""},
                                                                   b"<title>400 No required SSL certificate was sent</title>"))
    login = passive_enum.classify("lease.example.test", _res(302, {"location": "/_ah/conflogin?continue=x"}))
    assert iap[0] == "identity-gated"
    assert mtls[0] == "client-certificate gate"
    assert login[0] == "login page"
    assert [passive_enum.gate_of(label[0]) for label in (iap, mtls, login)] == [
        "identity provider", "client certificate", "application login"]
    assert passive_enum.gate_of("public application") is None
