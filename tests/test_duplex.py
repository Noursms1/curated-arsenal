"""The declaration exchange: one JSON line each way, decided one host at a time.

Written before the wiring, like the authoriser's tests, because these are the
properties the wiring must not lose: a channel cannot be opened without saying
what it is for, every declaration is decided again, a refusal reaches the child
as a refusal and never as an exception, and the chain does not fetch a host it
was refused.
"""

import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import duplex, net_guard, recon_authority, recon_declare  # noqa: E402
from engine.scope import Asset  # noqa: E402
from engine.sources import http, states  # noqa: E402


class _Scope:
    assets = [Asset("wildcard", "example.com")]
    out_of_scope = [Asset("exact", "blocked.example.com")]


def _channel(**over):
    authority = recon_authority.authority_for(_Scope(), "apex.test",
                                              **({"max_declarations": over["cap"]}
                                                 if "cap" in over else {}))
    return duplex.DeclarationChannel(
        authority.answer_line,
        "test: one host per declaration before it is fetched"), authority


# ------------------------------------------------------------------ the parent
def test_a_channel_cannot_be_opened_without_saying_what_it_is_for():
    with pytest.raises(duplex.DuplexError):
        duplex.DeclarationChannel(lambda declaration: {"allowed": True}, "   ")
    with pytest.raises(duplex.DuplexError):
        duplex.DeclarationChannel("not callable", "a purpose")


def test_a_line_that_is_not_a_declaration_is_output_not_a_question():
    channel, _ = _channel()
    assert channel.handle('{"step": "subdomains"}') is None
    assert channel.handle("plain text") is None
    assert channel.declarations == 0


def test_every_declaration_is_answered_again():
    channel, authority = _channel()
    line = json.dumps({"declare": {"host": "a.example.com", "seed": "crtsh"}})
    first = json.loads(channel.handle(line))
    second = json.loads(channel.handle(line))
    assert first["allowed"] is True and second["allowed"] is True
    assert authority.declarations == 2
    assert channel.declarations == 2


def test_a_refused_declaration_comes_back_as_a_refusal_with_its_party():
    channel, _ = _channel()
    answer = json.loads(channel.handle(
        json.dumps({"declare": {"host": "elsewhere.test", "seed": "crtsh"}})))
    assert answer["allowed"] is False
    assert answer["party"] == "program_scope"
    assert "discovery is not authorisation" in answer["sentence"]
    assert channel.refused == 1


def test_an_excluded_host_is_refused_by_the_program_s_own_words():
    channel, _ = _channel()
    answer = json.loads(channel.handle(
        json.dumps({"declare": {"host": "blocked.example.com", "seed": "crtsh"}})))
    assert answer["allowed"] is False
    assert answer["reason"] == "out_of_scope_entry"
    assert "excludes" in answer["sentence"]


def test_the_cap_is_reached_and_says_so():
    channel, _ = _channel(cap=1)
    line = json.dumps({"declare": {"host": "a.example.com", "seed": "crtsh"}})
    assert json.loads(channel.handle(line))["allowed"] is True
    capped = json.loads(channel.handle(line))
    assert capped["reason"] == "declaration_cap_reached"
    assert "cap of 1" in capped["sentence"]


def test_a_decision_that_cannot_be_written_is_a_refusal_not_a_crash():
    channel = duplex.DeclarationChannel(lambda declaration: {"allowed": True, "bad": {1, 2}},
                                        "test: an answer that cannot be written")
    answer = json.loads(channel.handle(json.dumps({"declare": {"host": "a.test"}})))
    assert answer["allowed"] is False
    assert answer["reason"] == "answer_not_writable"


# ------------------------------------------------------------------- the child
def test_a_closed_channel_is_a_refusal_and_never_a_yes():
    declarer = duplex.Declarer(out=io.StringIO(), inp=io.StringIO(""))
    answer = declarer.declare("a.example.com", "crtsh")
    assert answer["allowed"] is False
    assert answer["reason"] == "not_answered"
    assert declarer.refused == 1


def test_the_child_writes_one_line_and_reads_one_line():
    out = io.StringIO()
    inp = io.StringIO(json.dumps({"host": "a.example.com", "allowed": True}) + "\n")
    declarer = duplex.Declarer(out=out, inp=inp)
    answer = declarer.declare("a.example.com", "crtsh")
    assert answer["allowed"] is True
    written = out.getvalue().splitlines()
    assert len(written) == 1
    assert json.loads(written[0]) == {"declare": {"host": "a.example.com", "seed": "crtsh"}}
    assert declarer.round_trip_ms and declarer.round_trip_ms[0] >= 0


# ------------------------------------------------------- the chain's own fetch
class _Declarer:
    def __init__(self, allowed):
        self.allowed = set(allowed)
        self.asked = []

    def declare(self, host, seed=""):
        self.asked.append((host, seed))
        if host in self.allowed:
            return {"host": host, "allowed": True, "party": "program_scope"}
        return {"host": host, "allowed": False, "party": "program_scope",
                "reason": "not_in_program_scope",
                "sentence": "the program's scope does not cover %r: discovery is not "
                            "authorisation, so no request was made" % host}


class _Guard:
    def __init__(self):
        self.scopes = []

    def clear_scope(self):
        self.scopes.append([])

    def set_scope(self, entries):
        self.scopes.append(list(entries))


def _fetcher(allowed, answers=None):
    calls = []

    def fetch(url, **kwargs):
        calls.append(url)
        if answers is not None and url in answers:
            return answers[url]
        return http.Answer(url=url, state=states.ANSWERED, status=200, body="<html></html>")

    declarer = _Declarer(allowed)
    guard = _Guard()
    return recon_declare.DeclaringFetch(declarer, fetch=fetch, guard=guard), calls, declarer, guard


def test_the_host_is_declared_before_the_request_and_the_guard_is_told():
    fetcher, calls, declarer, guard = _fetcher({"a.example.com"})
    answer = fetcher("https://a.example.com/", timeout=1)
    assert answer.ok
    assert declarer.asked == [("a.example.com", "")]
    assert calls == ["https://a.example.com/"]
    assert guard.scopes == [[], ["a.example.com"]]


def test_a_refused_host_is_never_fetched():
    fetcher, calls, declarer, guard = _fetcher({"a.example.com"})
    answer = fetcher("https://elsewhere.test/", timeout=1)
    assert calls == []
    assert answer.ok is False
    assert answer.state == states.COULD_NOT_ASK
    assert "discovery is not authorisation" in answer.detail
    assert fetcher.ledger()["refused"][0]["host"] == "elsewhere.test"
    assert guard.scopes == []


def test_a_redirect_to_another_host_is_declared_before_it_is_followed():
    redirect = http.Answer(url="https://a.example.com/", state=states.ANSWERED, status=301,
                           headers={"location": "https://www.example.com/"})
    fetcher, calls, declarer, _guard = _fetcher({"a.example.com", "www.example.com"},
                                                answers={"https://a.example.com/": redirect})
    answer = fetcher("https://a.example.com/", timeout=1)
    assert calls == ["https://a.example.com/", "https://www.example.com/"]
    assert declarer.asked == [("a.example.com", ""),
                              ("www.example.com", "redirect from a.example.com")]
    assert answer.ok


def test_a_redirect_to_a_host_that_is_refused_is_not_followed():
    redirect = http.Answer(url="https://a.example.com/", state=states.ANSWERED, status=302,
                           headers={"location": "https://elsewhere.test/login"})
    fetcher, calls, _declarer, _guard = _fetcher({"a.example.com"},
                                                 answers={"https://a.example.com/": redirect})
    answer = fetcher("https://a.example.com/", timeout=1)
    assert calls == ["https://a.example.com/"]
    assert answer.status == 302
    assert "not followed" in answer.detail


def test_one_follow_and_never_a_chain():
    first = http.Answer(url="https://a.example.com/", state=states.ANSWERED, status=301,
                        headers={"location": "https://www.example.com/"})
    second = http.Answer(url="https://www.example.com/", state=states.ANSWERED, status=301,
                         headers={"location": "https://a.example.com/again"})
    fetcher, calls, _declarer, _guard = _fetcher(
        {"a.example.com", "www.example.com"},
        answers={"https://a.example.com/": first, "https://www.example.com/": second})
    answer = fetcher("https://a.example.com/", timeout=1)
    assert calls == ["https://a.example.com/", "https://www.example.com/"]
    assert answer.status == 301


def test_the_guard_list_only_grows_with_allowed_hosts():
    fetcher, _calls, _declarer, guard = _fetcher({"a.example.com", "b.example.com"})
    fetcher("https://a.example.com/", timeout=1)
    fetcher("https://elsewhere.test/", timeout=1)
    fetcher("https://b.example.com/", timeout=1)
    assert fetcher.allowed_hosts == ["a.example.com", "b.example.com"]
    assert guard.scopes[-1] == ["a.example.com", "b.example.com"]


def test_the_chain_fetches_its_page_through_the_fetcher():
    """The wiring's whole point: recon.run's own request is a declared one."""
    from engine import recon

    fetcher, calls, declarer, _guard = _fetcher({"apex.test"})
    # Attested: on this base the chain refuses its own page fetch when the
    # program's rules were not read and the run carries no attestation, so an
    # unattested run makes no request at all and there is nothing to declare.
    recon.run("apex.test", include_endpoints=False, max_route_checks=0, timeout=1,
              fetcher=fetcher, allow_attested=True)
    assert "https://apex.test/" in calls
    assert ("apex.test", "") in declarer.asked


# --------------------------------------------------------- through the runner
def test_the_runner_answers_a_child_that_declares():
    """The real child, the real pipes: a chain that declares gets answered."""
    from engine import recon_child, runner

    authority = recon_authority.authority_for(_Scope(), "apex.test")
    channel = duplex.DeclarationChannel(
        authority.answer_line, "test: the chain declares each host it fetches")
    job = {"target": "apex.test", "program": "test", "include_endpoints": False,
           "max_route_checks": 0, "timeout": 1, "allow_attested": True}
    result = runner.run_tool(module="engine.recon_child", stdin_data=json.dumps(job),
                             declarations=channel, scope_hosts=[],
                             scope_list_name=net_guard.PROGRAM_SCOPE_LIST, timeout=60)
    assert result["status"] == "ok", result.get("stderr")
    lines = [line for line in result["stdout"].strip().splitlines() if line.strip()]
    report = json.loads(lines[-1])
    assert report["apex"] == "apex.test"
    assert report["declarations"]["declarations"] >= 1
    assert report["declarations"]["round_trip_ms_mean"] is not None
    assert result["declarations"]["declarations"] == report["declarations"]["declarations"]
    assert authority.declarations == channel.declarations


def test_a_declaring_run_without_a_job_is_refused():
    from engine import runner

    channel = duplex.DeclarationChannel(lambda declaration: {"allowed": False},
                                        "test: no job on stdin")
    result = runner.run_tool(module="engine.recon_child", declarations=channel, timeout=5)
    assert result["status"] == "error"
    assert result["error_code"] == "tool_failed"
    assert channel.declarations == 0
