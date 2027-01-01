# -*- coding: utf-8 -*-
"""The authenticated crawl: one account's session, one host, stated bounds.

Two kinds of test live here. The rules are tested against a transport that answers from a
table, so each claim is one assertion about what the module decided. The five scenarios a
first proof needs - a successful login, an expired session, an off-scope redirect, a rate
limit and a 403 - are tested against a local app on loopback, with the real fetch, so the
proof is that the rules hold when a request is actually sent.

Nothing here reaches a program. The fixture app is `tests/crawl_fixtures.py`, and the
second app it starts counts requests that must stay at zero.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from engine import crawl, policy_read, sessions
from tests.crawl_fixtures import EXPIRED_SID, VALID_SID, FixtureSite


def _session(sid=VALID_SID, **over):
    row = {
        "label": "acme-test-account",
        "program": "acme",
        "host": "app.acme.test",
        "cookies": {"sid": sid},
        "headers": {"Authorization": "Bearer TOKEN-VALUE-77c1"},
        "account_owned": True,
        "verified": {
            "authenticated": True,
            "url": "https://app.acme.test/account",
            "status": 200,
            "anonymous_status": 401,
            "marker": "Signed in as",
        },
        "owner": {"id": "caller-1"},
    }
    row.update(over)
    return row


ALLOWED = (
    "Rules of engagement\n\n"
    "Limited usage of automated scanners is allowed. Authenticated testing with your own "
    "test account is allowed. Send no more than 5 requests per second.\n"
)

FORBIDDEN = (
    "Rules of engagement\n\n"
    "DO NOT use automated tools or scanners. Reports as such will be closed as N/A.\n"
)

AUTH_FORBIDDEN = (
    "Rules of engagement\n\n"
    "Limited usage of automated scanners is allowed. Authenticated testing is not permitted. "
    "Send no more than 5 requests per second.\n"
)

UNSTATED = (
    "Rules of engagement\n\n"
    "We run a bounty programme and welcome reports. Send no more than 5 requests per second.\n"
)


def _profile(rate=True, read_at="2026-12-30T00:00:00Z"):
    row = {
        "handle": "acme",
        "source": {"retrieved_via": "hackerone_api", "read_at": read_at},
        "automation": {"state": "allowed",
                       "quote": "Limited usage of automated scanners is allowed."},
    }
    if rate:
        row["request_rate"] = {"state": "stated", "per_second": 5,
                               "quote": "Send no more than 5 requests per second."}
    else:
        row["request_rate"] = {"state": "not_stated", "quote": None}
    return row


def _read(text=ALLOWED, profile=True):
    return policy_read.PolicyRead(program="acme", text=text, source="test",
                                  profile=_profile() if profile else None)


def _plan(**over):
    kwargs = dict(
        session=_session(), seed="https://app.acme.test/", read=_read(),
        assets=["app.acme.test"], max_requests=10, max_depth=2,
        now="2026-12-31T18:00:00Z",
    )
    kwargs.update(over)
    return crawl.plan(**kwargs)


class _Transport:
    """A fetch that answers from a table and remembers every request it was handed."""

    def __init__(self, pages, statuses=None, headers=None):
        self.pages = pages
        self.statuses = statuses or {}
        self.headers = headers or {}
        self.calls = []

    def __call__(self, url, request_headers, method="GET"):
        self.calls.append({"url": url, "headers": dict(request_headers), "method": method})
        status = self.statuses.get(url, 200)
        found = {"content-type": "text/html"}
        found.update(self.headers.get(url, {}))
        return status, found, self.pages.get(url, "<html><title>elsewhere</title></html>")

    @property
    def urls(self):
        return [call["url"] for call in self.calls]


SITE = {
    "https://app.acme.test/": (
        '<html><title>Home</title>'
        '<a href="/account">account</a>'
        '<a href="/logout">log out</a>'
        '<a href="https://elsewhere.test/landing">elsewhere</a>'
        '<form action="/search"><input name="q"></form>'
        '</html>'
    ),
    "https://app.acme.test/account": (
        '<html><title>Signed in as ' + VALID_SID + '</title>'
        '<a href="/reports?id=7">reports</a>'
        '<a href="/">home</a>'
        '</html>'
    ),
    "https://app.acme.test/reports?id=7": '<html><title>Reports</title></html>',
}
ECHO = {'https://app.acme.test/': '<title>Signed in as ' + VALID_SID + '</title>'}


def _walk(plan=None, session=None, **over):
    kwargs = dict(fetch=_Transport(SITE), sleep=lambda _: None)
    kwargs.update(over)
    return crawl.run(plan or _plan(), session or _session(), **kwargs)


# ------------------------------------------------------------------ the plan
def test_a_crawl_without_a_session_does_not_become_an_anonymous_one():
    plan = _plan(session=None)
    assert plan["state"] == crawl.NOT_READY
    assert plan["reasons"] == [crawl.NO_SESSION]
    assert plan["refusals"][0]["kind"] == crawl.KIND_SILENCE


def test_an_unverified_session_is_refused_by_name():
    plan = _plan(session=_session(verified={"authenticated": False}))
    assert plan["state"] == crawl.REFUSED
    assert plan["reasons"] == [crawl.SESSION_UNVERIFIED]
    assert "unverified" in plan["refusals"][0]["message"]


def test_a_session_that_does_not_say_the_account_is_the_users_is_refused():
    plan = _plan(session=_session(account_owned=False))
    assert plan["reasons"] == [crawl.SESSION_NOT_OWNED]


def test_a_seed_on_another_host_is_refused_and_names_both_hosts():
    plan = _plan(seed="https://elsewhere.test/")
    assert plan["reasons"] == [crawl.SEED_OFF_HOST]
    detail = plan["refusals"][0]["detail"]
    assert detail["seed_host"] == "elsewhere.test"
    assert detail["session_host"] == "app.acme.test"


def test_no_policy_read_is_named_and_is_not_a_permission():
    plan = _plan(read=None)
    assert plan["reasons"] == [crawl.POLICY_NOT_HELD]
    assert plan["state"] == crawl.NOT_READY


def test_a_policy_that_changed_since_the_profile_was_read_refuses_the_crawl():
    rewritten = ("Rules of engagement\n\nAutomated testing is permitted. Send no more than "
                 "5 requests per second.\n")
    plan = _plan(read=_read(text=rewritten, profile=True))
    assert plan["state"] == crawl.REFUSED
    assert crawl.POLICY_CHANGED in plan["reasons"]


class _StubRead:
    """A read whose freshness is a state a live read does not produce.

    A crawl always stands on a live read, so a real read answers `fresh`, `reread` or
    `changed`. The stub exists to show the mapping refuses every other state by name
    rather than assuming it is fine, so a change in the freshness module cannot silently
    widen what a crawl stands on.
    """

    def __init__(self, state):
        self.program = "acme"
        self.text = ALLOWED
        self.profile = _profile()
        self.rules = None
        self._state = state

    def profile_freshness(self):
        return {"state": self._state, "fresh": False, "note": "stubbed %s" % self._state}

    def verdict(self):
        return {"status": "allowed", "quote": "Limited usage of automated scanners is allowed."}

    def version(self):
        return {"sha256": "stub"}

    def snapshot(self):
        return {"program": "acme"}


def test_a_stale_reading_is_refused_by_name():
    plan = _plan(read=_StubRead("expired"))
    assert plan["reasons"] == [crawl.POLICY_STALE]


def test_a_reading_with_no_date_and_no_re_read_is_refused_by_name():
    plan = _plan(read=_StubRead("undated"))
    assert plan["reasons"] == [crawl.POLICY_UNDATED]


def test_an_undated_profile_that_was_re_read_now_stands():
    read = policy_read.PolicyRead(program="acme", text=ALLOWED, source="test",
                                  profile={"handle": "acme",
                                           "automation": {"state": "allowed",
                                                          "quote": "Limited usage of automated scanners is allowed."},
                                           "request_rate": {"state": "stated", "per_second": 5,
                                                            "quote": "Send no more than 5 requests per second."}})
    plan = _plan(read=read)
    assert plan["state"] == crawl.READY
    assert plan["policy"]["freshness"]["state"] == "reread"


def test_a_program_nobody_profiled_is_not_crawled():
    plan = _plan(read=_read(profile=False))
    assert plan["reasons"] == [crawl.NO_PROFILE]


def test_a_policy_that_forbids_automation_refuses_the_crawl_with_its_sentence():
    plan = _plan(read=_read(text=FORBIDDEN, profile=False))
    assert plan["state"] == crawl.REFUSED
    assert plan["reasons"] == [crawl.PROGRAM_PROHIBITS]
    assert "automated" in plan["refusals"][0]["message"].lower()


def test_a_policy_that_forbids_authenticated_testing_refuses_the_crawl():
    plan = _plan(read=_read(text=AUTH_FORBIDDEN))
    assert plan["reasons"] == [crawl.AUTHENTICATED_PROHIBITED]
    assert "Authenticated testing is not permitted" in plan["refusals"][0]["message"]


def test_a_policy_that_does_not_state_automation_is_not_a_permission():
    quiet = _profile()
    quiet["automation"] = {"state": "not_stated", "quote": None}
    read = policy_read.PolicyRead(program="acme", text=UNSTATED, source="test", profile=quiet)
    plan = _plan(read=read)
    assert plan["reasons"] == [crawl.AUTOMATION_NOT_STATED]
    assert plan["state"] == crawl.NOT_READY


def test_a_program_nobody_profiled_is_not_read_as_a_permission_either():
    plan = _plan(read=_read(text=UNSTATED, profile=False))
    assert crawl.NO_PROFILE in plan["reasons"]
    assert crawl.AUTOMATION_NOT_STATED in plan["reasons"]
    assert plan["state"] == crawl.NOT_READY


def test_no_scope_read_and_a_seed_outside_the_scope_are_different_claims():
    unknown = _plan(assets=None)
    outside = _plan(assets=["api.acme.test"])
    assert unknown["reasons"] == [crawl.SCOPE_UNKNOWN]
    assert unknown["state"] == crawl.NOT_READY
    assert outside["reasons"] == [crawl.SEED_OUT_OF_SCOPE]
    assert outside["state"] == crawl.REFUSED


def test_the_bounds_are_stated_by_the_caller_and_never_defaulted():
    missing = _plan(max_requests=None, max_depth=None)
    half = _plan(max_requests=5, max_depth=None)
    assert missing["reasons"] == [crawl.BOUNDS_NOT_STATED]
    assert missing["state"] == crawl.NOT_READY
    assert half["refusals"][0]["detail"]["missing"] == ["max_depth"]
    names = [name for name in vars(crawl) if "DEFAULT" in name.upper()]
    assert names == [], "the module carries no default budget: %s" % names


def test_a_bound_over_the_ceiling_is_refused_rather_than_clamped():
    plan = _plan(max_requests=crawl.MAX_REQUESTS_CEILING + 1)
    assert plan["reasons"] == [crawl.BOUNDS_OVER_CEILING]
    assert "max_requests" not in plan["bounds"]


def test_a_policy_that_states_no_rate_does_not_start_a_crawl():
    plan = _plan(read=_read(profile=True))
    assert plan["reasons"] == []
    assert plan["state"] == crawl.READY
    slow = crawl.plan(session=_session(), seed="https://app.acme.test/",
                      read=policy_read.PolicyRead(program="acme", text=ALLOWED, source="test",
                                                  profile=_profile(rate=False)),
                      assets=["app.acme.test"], max_requests=5, max_depth=1)
    assert slow["reasons"] == [crawl.RATE_NOT_STATED]
    assert slow["state"] == crawl.NOT_READY


def test_a_refusal_is_not_listed_beside_a_silence():
    plan = _plan(session=_session(verified={"authenticated": False}), max_requests=None,
                 max_depth=None, assets=None)
    assert plan["reasons"] == [crawl.SESSION_UNVERIFIED]
    assert all(row["kind"] == crawl.KIND_REFUSAL for row in plan["refusals"])


def test_the_plan_carries_the_session_labels_and_never_its_material():
    plan = _plan()
    blob = json.dumps(plan)
    assert VALID_SID not in blob
    assert "TOKEN-VALUE-77c1" not in blob
    assert plan["session"]["label"] == "acme-test-account"
    assert plan["session"]["verified"]["url"] == "https://app.acme.test/account"


def test_the_plan_records_the_policy_version_and_its_freshness():
    plan = _plan()
    assert plan["policy"]["read"] is True
    assert plan["policy"]["version"]["sha256"]
    assert plan["policy"]["freshness"]["fresh"] is True


def test_a_plan_that_changes_its_bounds_or_its_seed_is_a_different_plan():
    base = _plan()
    wider = _plan(max_requests=11)
    moved = _plan(seed="https://app.acme.test/home")
    assert base["plan_id"] != wider["plan_id"]
    assert base["plan_id"] != moved["plan_id"]
    assert base["plan_id"] == _plan()["plan_id"]


def test_every_plan_carries_a_declared_retention():
    assert _plan()["retention"]["days"] == crawl.RETENTION_DAYS
    assert "days" in _walk()["retention"]


# ------------------------------------------------------------------- the walk
def test_the_material_is_sent_with_every_request_and_kept_in_none():
    plan = _plan()
    transport = _Transport(SITE)
    record = crawl.run(plan, _session(), fetch=transport, sleep=lambda _: None)
    assert len(transport.calls) == 3
    for call in transport.calls:
        assert call["headers"]["Cookie"] == "sid=%s" % VALID_SID
        assert call["headers"]["Authorization"] == "Bearer TOKEN-VALUE-77c1"
    blob = json.dumps(record)
    assert VALID_SID not in blob
    assert "TOKEN-VALUE-77c1" not in blob
    assert record["material"] == {**record["material"], "kept": False,
                                  "applied_to_requests": 3}


def test_a_page_that_echoes_the_session_is_recorded_redacted():
    record = _walk()
    titles = [page["title"] for page in record["pages"]]
    assert "Signed in as [redacted]" in titles


def test_a_page_is_kept_as_a_digest_and_never_as_a_body():
    record = _walk()
    for page in record["pages"]:
        assert "body" not in page
        assert len(page["digest"]) == 64
        assert page["bytes"] > 0


def test_an_address_or_a_long_number_in_a_page_is_taken_out_of_the_record():
    site = {
        "https://app.acme.test/": (
            '<title>Signed in as someone@example.com</title>'
            '<a href="/orders?order=99887766">order</a>'
        ),
        "https://app.acme.test/orders?order=99887766": "<title>Order</title>",
    }
    record = crawl.run(_plan(), _session(), fetch=_Transport(site), sleep=lambda _: None)
    blob = json.dumps(record)
    assert "someone@example.com" not in blob
    assert "99887766" not in blob


def test_a_link_to_another_host_is_named_and_never_fetched():
    transport = _Transport(SITE)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert "https://elsewhere.test/landing" not in transport.urls
    assert any(row["reason"] == crawl.OFF_HOST and row["url"].startswith("https://elsewhere.test/")
               for row in record["skipped"])
    assert record["discovered"]["hosts"] == ["elsewhere.test"]
    assert record["discovered"]["authorised"] is False


def test_a_state_changing_link_is_skipped_by_the_word_that_named_it():
    transport = _Transport(SITE)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert "https://app.acme.test/logout" not in transport.urls
    skipped = [row for row in record["skipped"] if row["reason"] == crawl.STATE_CHANGING_PATH]
    assert skipped and skipped[0]["word"] == "logout"


def test_a_crawl_never_requests_a_path_nobody_linked_to():
    transport = _Transport(SITE)
    crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert set(transport.urls) == set(SITE), (
        "every request came from the seed or a link: %s" % transport.urls)


def test_a_url_two_pages_link_to_is_fetched_once():
    site = {
        "https://app.acme.test/": '<title>a</title><a href="/shared">s</a><a href="/shared">s</a>',
        "https://app.acme.test/shared": '<title>s</title><a href="/">home</a>',
    }
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://app.acme.test/", "https://app.acme.test/shared"]
    assert record["counts"]["already_seen"] >= 1


def test_a_redirect_is_not_a_page_and_its_target_is_followed_on_the_session_host():
    pages = {"https://app.acme.test/account": "<title>Account</title>"}
    transport = _Transport(pages, statuses={"https://app.acme.test/": 302},
                           headers={"https://app.acme.test/": {"location": "/account"}})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert record["redirects"][0]["status"] == 302
    assert record["redirects"][0]["followed"] is True
    assert record["pages"][0]["url"] == "https://app.acme.test/account"


def test_a_redirect_off_the_session_host_is_recorded_and_not_followed():
    transport = _Transport({}, statuses={"https://app.acme.test/": 301},
                           headers={"https://app.acme.test/": {"location": "https://elsewhere.test/"}})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert record["redirects"][0]["followed"] is False
    assert record["redirects"][0]["reason"] == crawl.OFF_HOST
    assert transport.urls == ["https://app.acme.test/"]
    assert record["pages"] == []


def test_a_redirect_to_a_sign_in_page_stops_the_walk():
    transport = _Transport({}, statuses={"https://app.acme.test/": 302},
                           headers={"https://app.acme.test/": {"location": "/login?next=/"}})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert record["outcome"] == "stopped"
    assert record["stop"]["reason"] == crawl.REDIRECT_TO_SIGN_IN
    assert record["coverage"]["frontier_exhausted"] is False


def test_a_refused_page_is_recorded_as_a_response_and_not_as_an_error():
    transport = _Transport({}, statuses={"https://app.acme.test/": 403})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert record["responses"][0]["status"] == 403
    assert record["pages"] == []
    assert record["outcome"] == "walked"


def test_a_401_is_a_named_session_expiry_and_stops_the_walk():
    site = {"https://app.acme.test/": '<title>a</title><a href="/one">1</a>',
            "https://app.acme.test/one": "<title>1</title>"}
    transport = _Transport(site, statuses={"https://app.acme.test/one": 401})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert record["outcome"] == "stopped"
    assert record["stop"]["reason"] == crawl.SESSION_EXPIRED
    assert transport.urls == ["https://app.acme.test/", "https://app.acme.test/one"]
    assert record["coverage"]["frontier_exhausted"] is False


def test_a_429_stops_the_walk_and_is_not_retried():
    transport = _Transport({}, statuses={"https://app.acme.test/": 429},
                           headers={"https://app.acme.test/": {"retry-after": "60"}})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert record["stop"]["reason"] == crawl.RATE_LIMITED
    assert record["stop"]["retry_after"] == "60"
    assert len(transport.urls) == 1


def test_a_fetch_that_could_not_be_made_stops_the_walk_with_its_code():
    def fetch(url, headers, method="GET"):
        raise crawl.CrawlError(crawl.FETCH_FAILED, "connection refused")

    record = crawl.run(_plan(), _session(), fetch=fetch, sleep=lambda _: None)
    assert record["outcome"] == "stopped"
    assert record["stop"]["reason"] == crawl.FETCH_FAILED


def test_the_depth_bound_stops_the_walk_and_names_what_it_did_not_fetch():
    site = {
        "https://app.acme.test/": '<title>a</title><a href="/one">1</a>',
        "https://app.acme.test/one": '<title>b</title><a href="/two">2</a>',
        "https://app.acme.test/two": '<title>c</title>',
    }
    transport = _Transport(site)
    record = crawl.run(_plan(max_depth=1), _session(), fetch=transport, sleep=lambda _: None)
    assert "https://app.acme.test/two" not in transport.urls
    assert any(row["reason"] == crawl.DEPTH_BUDGET for row in record["skipped"])


def test_a_crawl_cut_by_its_budget_says_so_and_never_reads_as_exhausted():
    site = {
        "https://app.acme.test/": ('<title>a</title><a href="/one">1</a><a href="/two">2</a>'
                                   '<a href="/three">3</a>'),
        "https://app.acme.test/one": "<title>1</title>",
        "https://app.acme.test/two": "<title>2</title>",
        "https://app.acme.test/three": "<title>3</title>",
    }
    transport = _Transport(site)
    record = crawl.run(_plan(max_requests=2), _session(), fetch=transport, sleep=lambda _: None)
    assert len(transport.urls) == 2
    assert record["coverage"]["capped"] is True
    assert record["coverage"]["frontier_exhausted"] is False
    assert record["coverage"]["not_fetched_total"] >= 1
    assert record["coverage"]["not_fetched"][0]["reason"] == crawl.REQUEST_BUDGET


def test_a_crawl_that_reached_the_end_of_the_frontier_is_exhausted():
    record = _walk()
    assert record["coverage"]["frontier_exhausted"] is True
    assert record["coverage"]["capped"] is False
    assert record["outcome"] == "walked"


def test_the_requests_are_paced_at_the_rate_the_policy_states():
    plan = _plan()
    waits = []
    crawl.run(plan, _session(), fetch=_Transport(SITE), sleep=waits.append)
    assert plan["pace"]["interval_seconds"] == 10.0
    assert waits == [10.0, 10.0], "one wait between requests and none before the first"


def test_a_head_request_is_allowed_and_a_write_verb_is_not():
    transport = _Transport(SITE)
    record = crawl.run(_plan(max_requests=1), _session(), fetch=transport,
                       sleep=lambda _: None, method="HEAD")
    assert transport.calls[0]["method"] == "HEAD"
    assert record["method"] == "HEAD"
    with pytest.raises(crawl.CrawlRefused) as refused:
        crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None, method="POST")
    assert refused.value.reason == "method_not_allowed"


def test_the_record_carries_the_session_proof_so_a_reader_sees_it_was_authenticated():
    record = _walk()
    assert record["authenticated"] is True
    assert record["session"]["verified"]["url"] == "https://app.acme.test/account"
    assert record["session"]["verified"]["anonymous_status"] == 401
    assert all(page["session_applied"] for page in record["pages"])


def test_a_run_refuses_a_plan_that_is_not_ready():
    with pytest.raises(crawl.CrawlRefused) as refused:
        crawl.run(_plan(session=None), _session(), fetch=_Transport(SITE), sleep=lambda _: None)
    assert refused.value.reason == "plan_not_ready"
    assert refused.value.detail["reasons"] == [crawl.NO_SESSION]


def test_a_session_that_is_not_the_plans_own_is_refused():
    other = _session(label="other", program="other", host="other.test")
    with pytest.raises(crawl.CrawlRefused) as refused:
        crawl.run(_plan(), other, fetch=_Transport(SITE), sleep=lambda _: None)
    assert refused.value.reason == "session_does_not_match_plan"


def test_a_record_that_still_carries_the_material_is_refused_not_returned(monkeypatch):
    monkeypatch.setattr(sessions, "scrub_document", lambda value, secrets, keep=(): value)
    with pytest.raises(crawl.CrawlError) as failed:
        crawl.run(_plan(), _session(), fetch=_Transport(ECHO), sleep=lambda _: None)
    assert failed.value.code == "material_in_record"


def test_every_reason_the_module_can_give_is_in_the_table():
    table = {row["reason"]: row["kind"] for row in crawl.refusals_table()}
    assert set(table) == set(crawl.KINDS)
    assert table[crawl.SEED_OUT_OF_SCOPE] == crawl.KIND_REFUSAL
    assert table[crawl.SCOPE_UNKNOWN] == crawl.KIND_SILENCE


# --------------------------------------------------------------- the origin
# What is in scope is an origin: a scheme, a host and the port the request would reach.
# A host name alone says nothing about the other two, so a link that keeps the host and
# changes either one is a different origin and is never fetched.

def test_a_different_scheme_on_the_same_host_is_never_fetched():
    site = {"https://app.acme.test/": '<html><a href="http://app.acme.test/plain">plain</a></html>'}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert "http://app.acme.test/plain" not in transport.urls
    assert any(row["reason"] == crawl.OUT_OF_SCOPE for row in record["skipped"])


def test_a_different_port_on_the_same_host_is_never_fetched():
    site = {"https://app.acme.test/": '<html><a href="https://app.acme.test:8443/admin">a</a></html>'}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert all(":8443" not in url for url in transport.urls)
    assert any(row["reason"] == crawl.OUT_OF_SCOPE for row in record["skipped"])


def test_the_default_port_written_explicitly_is_the_same_origin():
    site = {"https://app.acme.test/": '<html><a href="https://app.acme.test:443/account">a</a></html>'}
    transport = _Transport(site)
    crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert "https://app.acme.test/account" in transport.urls


def test_a_host_with_a_trailing_dot_is_the_same_origin():
    site = {"https://app.acme.test/": '<html><a href="https://app.acme.test./account">a</a></html>'}
    transport = _Transport(site)
    crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert "https://app.acme.test/account" in transport.urls


def test_a_url_with_userinfo_is_named_and_never_fetched():
    site = {"https://app.acme.test/":
            '<html><a href="https://user:pw@app.acme.test/account">a</a></html>'}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert all("user:pw" not in url for url in transport.urls)
    assert any(row["reason"] == crawl.ORIGIN_UNREADABLE for row in record["skipped"])


def test_a_percent_encoded_host_is_named_and_never_fetched():
    site = {"https://app.acme.test/": '<html><a href="https://app%2Eacme.test/account">a</a></html>'}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://app.acme.test/"]
    assert any(row["reason"] == crawl.ORIGIN_UNREADABLE for row in record["skipped"])


def test_a_numeric_host_that_is_not_an_address_is_named_and_never_fetched():
    site = {"https://app.acme.test/": '<html><a href="https://2130706433/account">a</a></html>'}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://app.acme.test/"]
    assert any(row["reason"] == crawl.ORIGIN_UNREADABLE for row in record["skipped"])


def test_a_redirect_to_another_origin_is_recorded_and_never_requested():
    url = "https://app.acme.test/"
    transport = _Transport({url: "<html>x</html>"}, statuses={url: 302},
                           headers={url: {"location": "https://elsewhere.test/landing"}})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == [url]
    assert record["redirects"][0]["followed"] is False
    assert record["redirects"][0]["reason"] == crawl.OFF_HOST


def test_a_redirect_to_a_weaker_scheme_is_recorded_and_never_requested():
    url = "https://app.acme.test/"
    transport = _Transport({url: "<html>x</html>"}, statuses={url: 302},
                           headers={url: {"location": "http://app.acme.test/account"}})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == [url]
    assert record["redirects"][0]["reason"] == crawl.OUT_OF_SCOPE


def test_an_asset_written_as_a_url_authorises_only_that_origin():
    plan = _plan(seed="http://app.acme.test:8080/", assets=["http://app.acme.test:8080"])
    site = {"http://app.acme.test:8080/": (
        '<html><a href="http://app.acme.test:8080/account">inside</a>'
        '<a href="http://app.acme.test/">other port</a></html>')}
    transport = _Transport(site)
    crawl.run(plan, _session(), fetch=transport, sleep=lambda _: None)
    assert "http://app.acme.test:8080/account" in transport.urls
    assert "http://app.acme.test/" not in transport.urls


def test_a_bare_host_asset_inherits_the_seed_scheme_and_port():
    plan = _plan(seed="http://app.acme.test:8080/", assets=["app.acme.test"])
    site = {"http://app.acme.test:8080/": (
        '<html><a href="http://app.acme.test:8080/account">inside</a>'
        '<a href="https://app.acme.test/secure">other scheme</a></html>')}
    transport = _Transport(site)
    crawl.run(plan, _session(), fetch=transport, sleep=lambda _: None)
    assert "http://app.acme.test:8080/account" in transport.urls
    assert all(not url.startswith("https://") for url in transport.urls)


def test_a_unicode_host_and_its_punycode_are_one_origin():
    plan = _plan(seed="https://xn--mnchen-3ya.test/", assets=["xn--mnchen-3ya.test"],
                 session=_session(host="xn--mnchen-3ya.test"))
    site = {"https://xn--mnchen-3ya.test/":
            '<html><a href="https://münchen.test/account">a</a></html>'}
    transport = _Transport(site)
    crawl.run(plan, _session(host="xn--mnchen-3ya.test"), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://xn--mnchen-3ya.test/",
                              "https://xn--mnchen-3ya.test/account"]


def test_a_label_over_sixty_three_characters_is_refused():
    long_label = "a" * 64 + ".test"
    site = {"https://app.acme.test/":
            '<html><a href="https://%s/account">a</a></html>' % long_label}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://app.acme.test/"]
    assert any(row["reason"] == crawl.ORIGIN_UNREADABLE for row in record["skipped"])


def test_a_sharp_s_host_is_not_folded_onto_its_ascii_twin():
    """The IDNA fold turns faß into fass; a scope written for fass must not admit it."""
    plan = _plan(seed="https://fass.test/", assets=["fass.test"],
                 session=_session(host="fass.test"))
    site = {"https://fass.test/": '<html><a href="https://faß.test/account">a</a></html>'}
    transport = _Transport(site)
    record = crawl.run(plan, _session(host="fass.test"), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://fass.test/"]
    assert any(row["reason"] == crawl.ORIGIN_UNREADABLE for row in record["skipped"])


def test_the_hex_the_octal_and_the_short_numeric_hosts_are_refused():
    site = {"https://app.acme.test/": (
        '<html><a href="https://0x7f000001/account">a</a>'
        '<a href="https://0177.0.0.1/account">b</a>'
        '<a href="https://127.1/account">c</a></html>')}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://app.acme.test/"]
    assert sum(1 for row in record["skipped"]
               if row["reason"] == crawl.ORIGIN_UNREADABLE) == 3


def test_an_encoded_character_in_the_host_is_refused():
    site = {"https://app.acme.test/":
            '<html><a href="https://%61pp.acme.test/account">a</a></html>'}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://app.acme.test/"]
    assert any(row["reason"] == crawl.ORIGIN_UNREADABLE for row in record["skipped"])


def test_an_encoded_port_is_refused():
    site = {"https://app.acme.test/":
            '<html><a href="https://app.acme.test:%34%34%33/account">a</a></html>'}
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert transport.urls == ["https://app.acme.test/"]
    assert any(row["reason"] == crawl.ORIGIN_UNREADABLE for row in record["skipped"])


def test_an_encoded_path_on_an_in_scope_origin_is_requested():
    """The refusal is no wider than the host and the port: a path is still a path."""
    site = {"https://app.acme.test/": '<html><a href="/a%20b">a</a></html>'}
    transport = _Transport(site)
    crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)
    assert "https://app.acme.test/a%20b" in transport.urls


def test_an_asset_naming_a_path_is_refused_by_name():
    plan = _plan(assets=["https://app.acme.test/admin"])
    assert plan["state"] == crawl.REFUSED
    assert plan["reasons"] == [crawl.SCOPE_PATH_UNSUPPORTED]
    assert plan["refusals"][0]["detail"]["assets"] == ["https://app.acme.test/admin"]


def test_an_asset_naming_a_query_or_a_fragment_is_refused_by_name():
    for asset in ("https://app.acme.test/?x=1", "https://app.acme.test/#top"):
        plan = _plan(assets=[asset])
        assert plan["state"] == crawl.REFUSED
        assert plan["reasons"] == [crawl.SCOPE_PATH_UNSUPPORTED]
        assert plan["refusals"][0]["detail"]["assets"] == [asset]


def test_a_seed_outside_the_origin_its_assets_authorise_is_refused():
    """Same host, different scheme: the asset names https, the seed is http."""
    plan = _plan(seed="http://app.acme.test/", assets=["https://app.acme.test"])
    assert plan["state"] == crawl.REFUSED
    assert plan["reasons"] == [crawl.SEED_OUT_OF_SCOPE]
    assert plan["refusals"][0]["detail"]["origin"] == "http://app.acme.test:80"


# ------------------------------------------------- the five local fixtures
def _fixture_plan(site, *, seed="/", sid=VALID_SID, **over):
    kwargs = dict(
        session=_session(sid=sid, host=site.app.host, program="acme"),
        seed=site.app.url(seed), read=_read(), assets=[site.app.host],
        max_requests=6, max_depth=2,
    )
    kwargs.update(over)
    return crawl.plan(**kwargs)


def _fixture_session(site, sid=VALID_SID):
    return _session(sid=sid, host=site.app.host, program="acme")


def test_fixture_a_successful_login_is_the_only_thing_that_answers_200():
    with FixtureSite() as site:
        with pytest.raises(urllib.error.HTTPError) as anonymous:
            urllib.request.urlopen(site.app.url("/"), timeout=5)
        assert anonymous.value.code == 401

        plan = _fixture_plan(site, seed="/account")
        assert plan["state"] == crawl.READY, plan["refusals"]
        record = crawl.run(plan, _fixture_session(site), sleep=lambda _: None)

    assert record["outcome"] == "walked"
    assert record["pages"][0]["status"] == 200
    assert record["pages"][0]["title"] == "Signed in as the fixture account"
    assert site.app.requests[-1]["sid"] == VALID_SID
    assert record["session"]["verified"]["anonymous_status"] == 401


def test_fixture_an_expired_session_is_a_named_stop_and_nothing_is_retried():
    with FixtureSite() as site:
        plan = _fixture_plan(site, seed="/", sid=EXPIRED_SID)
        assert plan["state"] == crawl.READY
        record = crawl.run(plan, _fixture_session(site, sid=EXPIRED_SID), sleep=lambda _: None)
        asked = len(site.app.requests)

    assert record["outcome"] == "stopped"
    assert record["stop"]["reason"] == crawl.SESSION_EXPIRED
    assert record["requests_sent"] == 1
    assert asked == 1, "an expired session is not retried: %s" % site.app.paths
    assert record["pages"] == []


def test_fixture_a_redirect_out_of_scope_is_recorded_and_the_other_host_is_never_asked():
    with FixtureSite() as site:
        plan = _fixture_plan(site, seed="/redirect")
        assert plan["state"] == crawl.READY
        record = crawl.run(plan, _fixture_session(site), sleep=lambda _: None)
        elsewhere_asked = list(site.elsewhere.requests)

    assert elsewhere_asked == [], "the off-scope host received: %s" % elsewhere_asked
    assert record["redirects"][0]["status"] == 302
    assert record["redirects"][0]["followed"] is False
    assert record["redirects"][0]["reason"] == crawl.OFF_HOST
    assert record["discovered"]["hosts"] == ["localhost"]
    assert record["discovered"]["authorised"] is False


def test_fixture_a_rate_limit_stops_the_walk_and_is_not_retried():
    with FixtureSite() as site:
        plan = _fixture_plan(site, seed="/rate-limited")
        assert plan["state"] == crawl.READY
        record = crawl.run(plan, _fixture_session(site), sleep=lambda _: None)
        asked = len(site.app.requests)

    assert record["outcome"] == "stopped"
    assert record["stop"]["reason"] == crawl.RATE_LIMITED
    assert record["stop"]["retry_after"] == "60"
    assert asked == 1, "a rate limit is not retried: %s" % site.app.paths


def test_fixture_a_403_is_a_response_and_not_a_stop():
    with FixtureSite() as site:
        plan = _fixture_plan(site, seed="/forbidden")
        assert plan["state"] == crawl.READY
        record = crawl.run(plan, _fixture_session(site), sleep=lambda _: None)

    assert record["outcome"] == "walked"
    assert record["responses"][0]["status"] == 403
    assert record["coverage"]["frontier_exhausted"] is True
    assert record["pages"] == []


# ------------------------------------ what the proof says, and what a record keeps
JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
       "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")


def test_the_plan_says_which_proof_level_the_session_reached():
    with_marker = _plan()["session"]["verified"]
    assert with_marker["proof_level"] == sessions.PROOF_IDENTITY

    without = _plan(session=_session(verified={
        "authenticated": True, "url": "https://app.acme.test/account",
        "status": 200, "anonymous_status": 401,
    }))["session"]["verified"]
    assert without["proof_level"] == sessions.PROOF_AUTHENTICATED_ONLY
    assert "marker" not in without


def test_a_stored_proof_cannot_claim_an_identity_it_never_reached():
    with pytest.raises(sessions.SessionError) as refused:
        sessions.normalise(_session(verified={
            "authenticated": True, "url": "https://app.acme.test/account",
            "status": 200, "anonymous_status": 401, "proof_level": "identity",
        }))
    assert refused.value.code == "unverified_session"


def test_a_session_without_an_owner_is_not_walked():
    plan = _plan(session=_session(owner=None))
    assert plan["state"] == crawl.REFUSED
    assert crawl.SESSION_UNATTRIBUTED in plan["reasons"]


def test_the_plan_names_the_seal_time_and_says_the_age_is_unknown():
    block = _plan()["session"]
    assert "created_at" not in block, "a seal time is not a capture time"
    assert "sealed_at" in block
    assert block["age"]["known"] is False


def test_a_seed_that_cannot_be_recorded_is_refused_by_name():
    plan = _plan(seed="https://app.acme.test/?token=SEKRET-9f2")
    assert plan["state"] == crawl.REFUSED
    assert crawl.SEED_NOT_RECORDABLE in plan["reasons"]


def test_a_secret_in_a_link_leaves_the_record_and_not_the_request():
    site = {
        "https://app.acme.test/": ('<title>a</title>'
                                   '<a href="/reports?access_token=SEKRET-9f2">r</a>'),
        "https://app.acme.test/reports?access_token=SEKRET-9f2": "<title>Reports</title>",
    }
    transport = _Transport(site)
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)

    assert "https://app.acme.test/reports?access_token=SEKRET-9f2" in transport.urls
    assert record["pages"][1]["url"] ==         "https://app.acme.test/reports?access_token=[redacted]"
    assert "SEKRET-9f2" not in json.dumps(record)


def test_a_value_shaped_like_a_jwt_is_redacted_whatever_its_name():
    site = {
        "https://app.acme.test/": '<title>a</title><a href="/x?q=%s">x</a>' % JWT,
        "https://app.acme.test/x?q=" + JWT: "<title>X</title>",
    }
    record = crawl.run(_plan(), _session(), fetch=_Transport(site), sleep=lambda _: None)
    assert record["pages"][1]["url"] == "https://app.acme.test/x?q=[redacted]"
    assert JWT not in json.dumps(record)


def test_a_query_that_names_no_secret_is_kept_as_it_was():
    site = {
        "https://app.acme.test/": '<title>a</title><a href="/reports?id=7&page=2">r</a>',
        "https://app.acme.test/reports?id=7&page=2": "<title>Reports</title>",
    }
    record = crawl.run(_plan(), _session(), fetch=_Transport(site), sleep=lambda _: None)
    assert record["pages"][1]["url"] == "https://app.acme.test/reports?id=7&page=2"


def test_a_form_action_carries_its_secret_out_of_the_record():
    site = {"https://app.acme.test/": ('<title>a</title>'
                                       '<form action="/search?api_key=abcd1234ef">'
                                       '<input name="q"></form>')}
    record = crawl.run(_plan(), _session(), fetch=_Transport(site), sleep=lambda _: None)
    assert record["pages"][0]["forms"] == ["https://app.acme.test/search?api_key=[redacted]"]


def test_a_fragment_is_never_recorded():
    site = {
        "https://app.acme.test/": '<title>a</title><a href="/reports#top">r</a>',
        "https://app.acme.test/reports": "<title>Reports</title>",
    }
    record = crawl.run(_plan(), _session(), fetch=_Transport(site), sleep=lambda _: None)
    assert record["pages"][1]["url"] == "https://app.acme.test/reports"


def test_a_walk_whose_pages_all_answered_403_says_so_in_its_statuses():
    transport = _Transport({}, statuses={"https://app.acme.test/": 403})
    record = crawl.run(_plan(), _session(), fetch=transport, sleep=lambda _: None)

    assert "complete" not in record["coverage"], "the old name is gone, not aliased"
    assert record["coverage"]["frontier_exhausted"] is True
    assert record["coverage"]["statuses"] == {"403": 1}
    assert record["coverage"]["stop"] is None


def test_a_stopped_walk_names_its_stop_and_a_cut_one_names_the_cap_it_touched():
    stopped = crawl.run(
        _plan(), _session(),
        fetch=_Transport({}, statuses={"https://app.acme.test/": 429},
                         headers={"https://app.acme.test/": {"retry-after": "60"}}),
        sleep=lambda _: None)
    assert stopped["coverage"]["frontier_exhausted"] is False
    assert stopped["coverage"]["stop"] == crawl.RATE_LIMITED
    assert stopped["coverage"]["statuses"] == {"429": 1}

    cut = crawl.run(_plan(max_requests=1), _session(),
                    fetch=_Transport(SITE), sleep=lambda _: None)
    assert cut["coverage"]["capped"] is True
    assert cut["coverage"]["caps_touched"] == ["max_requests"]

    shallow = crawl.run(_plan(max_depth=0), _session(),
                        fetch=_Transport(SITE), sleep=lambda _: None)
    assert shallow["coverage"]["caps_touched"] == ["max_depth"]
