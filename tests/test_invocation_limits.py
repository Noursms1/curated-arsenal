# -*- coding: utf-8 -*-
"""What a key may spend: a minute's rate, a day's quota, and one run at a time.

The acceptance this file holds, in the words it was asked for:

  * the eleventh request in a minute is refused, with the limit and the time left;
  * a second key under one caller does not raise the ceiling;
  * a second invocation while one is running is refused - the declared rule is
    "refused", not "queued" - and it never runs in parallel;
  * invocation 101 in a day is refused, and a sign-in or a settings check spends none
    of the costly quota;
  * the settings panel and the admin view show the same number, with what is left,
    when it resets and when the key expires;
  * a refusal that names a time names the latest blocking moment, and an attempt
    before it is refused while an attempt at it succeeds.

Counting rules, tested here rather than assumed: an accepted invocation counts when it
starts, even if it fails afterwards; a request refused before it starts spends
nothing; a run the scope guard refused before it let a connection out spends nothing
either, because it sent nothing; a concurrency slot is released on success, on failure,
on timeout and by lease expiry when the process holding it never comes back.
"""
from __future__ import annotations

import datetime
import json
import re
import threading
import time

import pytest

import app as app_module
from conftest import ADMIN_SECRET, BASE_DIR, PROGRAM, SCOPE_HOST, TEST_KEY

from engine import limits, quota, security
from engine.access import AccessControl, FileStateStore
from engine.keys import KeyStore, hash_key
from engine.plans import PlanCatalogue

KEY_A = "first-key-0123456789abcdefghijklmn"
KEY_B = "second-key-0123456789abcdefghijklm"
ACCOUNT = "acct-one"
TOOL = "cidr_subnet_calculator"
ARGV = {"args": ["10.0.0.0/8"]}


def tomorrow() -> str:
    return (datetime.datetime.now(datetime.timezone.utc).date()
            + datetime.timedelta(days=1)).isoformat()


@pytest.fixture
def shared(tmp_path):
    """Two keys that name one account, and an app whose routes use them.

    This is the shape the ceiling is about: a person with a laptop and a phone. Two
    keys, one caller, one set of numbers.
    """
    keys_path = tmp_path / "keys.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": [
        {"label": "laptop", "sha256": hash_key(KEY_A),
         "created_at": "2026-12-15T12:00:00.000Z", "account": ACCOUNT},
        {"label": "phone", "sha256": hash_key(KEY_B),
         "created_at": "2026-12-15T12:00:00.000Z", "account": ACCOUNT},
    ]}), encoding="utf-8")
    key_store = KeyStore(str(keys_path))
    state = FileStateStore(str(tmp_path / "state.json"))
    access = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: state,
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    previous_keys = app_module.app.config.get("ARSENAL_KEY_STORE")
    previous_access = app_module.app.config.get("ARSENAL_ACCESS")
    app_module.app.config["ARSENAL_KEY_STORE"] = key_store
    app_module.app.config["ARSENAL_ACCESS"] = access
    app_module.app.config["TESTING"] = True
    try:
        with app_module.app.test_client() as client:
            yield {"client": client, "access": access, "key_store": key_store,
                   "a": {"X-Arsenal-Key": KEY_A}, "b": {"X-Arsenal-Key": KEY_B}}
    finally:
        if previous_keys is None:
            app_module.app.config.pop("ARSENAL_KEY_STORE", None)
        else:
            app_module.app.config["ARSENAL_KEY_STORE"] = previous_keys
        if previous_access is None:
            app_module.app.config.pop("ARSENAL_ACCESS", None)
        else:
            app_module.app.config["ARSENAL_ACCESS"] = previous_access


def numbers(client, headers):
    payload = client.get("/api/whoami", headers=headers).get_json()["result"]
    return payload


def spend(account, count, limit=100):
    for _ in range(count):
        spent, _status = quota.QUOTA.consume(account, limit)
        assert spent


# ---------------------------------------------------------------- the minute
def test_the_eleventh_request_in_a_minute_is_refused(access_client, auth):
    for _ in range(10):
        assert access_client.get("/api/whoami", headers=auth).status_code == 200
    refused = access_client.get("/api/whoami", headers=auth)
    assert refused.status_code == 429
    error = refused.get_json()["error"]
    assert error["code"] == "rate_limited"
    assert error["detail"]["limit_per_minute"] == 10
    assert error["detail"]["window_seconds"] == 60
    retry = error["detail"]["retry_after_seconds"]
    assert 1 <= retry <= 60
    assert refused.headers["Retry-After"] == str(retry)
    assert error["detail"]["retry_at"].endswith("Z")


def test_a_second_key_under_the_same_caller_does_not_raise_the_ceiling(shared):
    client, a, b = shared["client"], shared["a"], shared["b"]
    for _ in range(5):
        assert client.get("/api/whoami", headers=a).status_code == 200
        assert client.get("/api/whoami", headers=b).status_code == 200
    # Ten requests across two keys: the caller's window is full, whichever key asks.
    refused = client.get("/api/whoami", headers=b)
    assert refused.status_code == 429
    assert refused.get_json()["error"]["code"] == "rate_limited"
    assert refused.get_json()["error"]["detail"]["limit_per_minute"] == 10


def test_the_two_keys_are_one_account(shared):
    access = shared["access"]
    rows = {row["label"]: row for row in access.list_callers()}
    assert rows["laptop"]["account"] == rows["phone"]["account"] == ACCOUNT


# ---------------------------------------------------------------- one at a time
def test_a_second_invocation_while_one_runs_is_refused(shared, monkeypatch):
    """The declared rule is refused, never queued, and never in parallel."""
    client = shared["client"]
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()

    def blocking_run(tool, argv, *args, **kwargs):
        started.set()
        assert release.wait(10), "the first run was never released"
        return {"status": "ok", "stdout": json.dumps({"status": "ok"}), "stderr": "",
                "exit_code": 0, "duration_ms": 1}

    monkeypatch.setattr(app_module, "_run_one", blocking_run)

    outcome = {}

    def first():
        with app_module.app.test_client() as other:
            outcome["status"] = other.post(
                "/api/run_tool/%s" % TOOL, json=ARGV,
                headers={"X-Arsenal-Key": KEY_A}).status_code
        finished.set()

    thread = threading.Thread(target=first)
    thread.start()
    try:
        assert started.wait(10), "the first run never started"
        refused = client.post("/api/run_tool/%s" % TOOL, json=ARGV,
                              headers={"X-Arsenal-Key": KEY_B})
        assert refused.status_code == 429
        error = refused.get_json()["error"]
        assert error["code"] == "concurrency_limited"
        assert error["detail"]["concurrency"]["max_concurrency"] == 1
        assert error["detail"]["concurrency"]["in_flight"] == 1
    finally:
        release.set()
        thread.join(10)
    assert finished.is_set()
    assert outcome.get("status") == 200
    # The slot came back with the first run: the next one is admitted.
    monkeypatch.setattr(app_module, "_run_one",
                        lambda *args, **kwargs: {"status": "ok", "stdout": "", "stderr": "",
                                                 "exit_code": 0, "duration_ms": 1})
    assert client.post("/api/run_tool/%s" % TOOL, json=ARGV,
                       headers={"X-Arsenal-Key": KEY_B}).status_code == 200


def test_a_slot_whose_owner_died_is_reclaimed_by_its_lease(shared):
    """A crashed worker must not turn a ceiling of one into a dead key."""
    guard = quota.CONCURRENCY
    lease = guard.lease_seconds
    admitted, _first = guard.acquire(ACCOUNT, 1, now=1000.0)
    assert admitted
    again, held = guard.acquire(ACCOUNT, 1, now=1000.0 + lease - 1)
    assert again is False
    assert held["in_flight"] == 1
    assert held["slot_frees_in_seconds"] == 1
    # The owner never came back. Past the lease the slot is reused.
    reclaimed, status = guard.acquire(ACCOUNT, 1, now=1000.0 + lease + 1)
    assert reclaimed is True
    assert status["in_flight"] == 1


# ---------------------------------------------------------------- the day
def test_invocation_101_in_a_day_is_refused(shared, admin_headers=None):
    client, a = shared["client"], shared["a"]
    access = shared["access"]
    # A ceiling high enough that the minute window is not what refuses: this test is
    # about the day. The exception is itself the declared-number path.
    access.set_limits("laptop", {"rate_limit_per_minute": 500, "daily_quota": 100,
                                 "max_concurrency": 1,
                                 "reason": "a test of the daily boundary",
                                 "expires_at": tomorrow()})
    spend(ACCOUNT, 99)
    assert client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a).status_code == 200
    assert quota.QUOTA.status(ACCOUNT, 100)["used"] == 100
    refused = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert refused.status_code == 429
    error = refused.get_json()["error"]
    assert error["code"] == "quota_exhausted"
    assert error["detail"]["quota"]["limit"] == 100
    assert error["detail"]["quota"]["used"] == 100
    assert error["detail"]["quota"]["remaining"] == 0
    assert error["detail"]["quota"]["resets_at"].endswith("T00:00:00.000Z")


def test_a_sign_in_or_a_settings_check_spends_no_costly_quota(shared):
    client, a = shared["client"], shared["a"]
    for _ in range(5):
        assert client.get("/api/whoami", headers=a).status_code == 200
    status = quota.QUOTA.status(ACCOUNT, 100)
    assert status["used"] == 0
    assert status["remaining"] == 100


def test_an_accepted_invocation_counts_even_when_it_fails(shared, monkeypatch):
    client, a = shared["client"], shared["a"]
    monkeypatch.setattr(app_module, "_run_one",
                        lambda *args, **kwargs: {"status": "error", "error_code": "tool_failed",
                                                 "message": "the tool exited 1",
                                                 "stdout": "", "stderr": "boom",
                                                 "exit_code": 1, "duration_ms": 1})
    failed = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert failed.status_code == 502
    assert failed.get_json()["error"]["code"] == "tool_failed"
    assert quota.QUOTA.status(ACCOUNT, 100)["used"] == 1


def test_a_request_refused_before_it_starts_spends_nothing(shared):
    client, a = shared["client"], shared["a"]
    admitted, _status = quota.CONCURRENCY.acquire(ACCOUNT, 1)
    assert admitted
    try:
        refused = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
        assert refused.status_code == 429
        assert refused.get_json()["error"]["code"] == "concurrency_limited"
    finally:
        quota.CONCURRENCY.release(ACCOUNT)
    assert quota.QUOTA.status(ACCOUNT, 100)["used"] == 0


def test_a_run_the_guard_refused_spends_no_scan(shared, monkeypatch):
    """The refusal says the request was not sent, so the day keeps that scan.

    A run refused at the scope guard has sent nothing: charging it spends the
    allowance on work that did not happen, which is the same mistake as charging
    a request refused before it started. The guard's own log is the evidence, and
    it is read rather than the tool's word for what it did.
    """
    client, a = shared["client"], shared["a"]
    monkeypatch.setattr(app_module, "_run_one", lambda *args, **kwargs: {
        "status": "error", "error_code": "tool_failed",
        "message": "this application's guard refused 'in-scope.test': this run's target list does not include it, so the request was not sent",
        "stdout": "", "stderr": "", "exit_code": 1, "duration_ms": 1,
        "connections": 1,
        "guard": [{"host": "in-scope.test", "port": 443, "claimed_host": None,
                   "verdict": "refused", "cause": "outside_approved_scope",
                   "reason": "the request was not sent"}],
    })
    refused = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert refused.status_code == 502
    assert quota.QUOTA.status(ACCOUNT, 100)["used"] == 0


def test_a_run_that_got_one_connection_out_keeps_its_charge(shared, monkeypatch):
    """A refund is for a run that sent nothing, not for a run that failed.

    The first connection went out and the second was refused, so the work the
    counter measures happened and the scan stays spent.
    """
    client, a = shared["client"], shared["a"]
    monkeypatch.setattr(app_module, "_run_one", lambda *args, **kwargs: {
        "status": "error", "error_code": "tool_failed", "message": "the tool exited 1",
        "stdout": "", "stderr": "boom", "exit_code": 1, "duration_ms": 1,
        "connections": 2,
        "guard": [
            {"host": "in-scope.test", "port": 443, "claimed_host": None,
             "verdict": "allowed", "cause": None, "reason": None},
            {"host": "elsewhere.test", "port": 443, "claimed_host": None,
             "verdict": "refused", "cause": "outside_approved_scope",
             "reason": "the request was not sent"},
        ],
    })
    failed = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert failed.status_code == 502
    assert quota.QUOTA.status(ACCOUNT, 100)["used"] == 1


def test_a_run_that_wrote_no_guard_log_keeps_its_charge(shared, monkeypatch):
    """No log is not a refund: an unmeasured run is charged like any other."""
    client, a = shared["client"], shared["a"]
    monkeypatch.setattr(app_module, "_run_one", lambda *args, **kwargs: {
        "status": "error", "error_code": "tool_failed", "message": "the tool exited 1",
        "stdout": "", "stderr": "boom", "exit_code": 1, "duration_ms": 1,
        "connections": None, "guard": None,
    })
    failed = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert failed.status_code == 502
    assert quota.QUOTA.status(ACCOUNT, 100)["used"] == 1


# ---------------------------------------------------------------- the slot
def test_the_slot_is_released_on_success(shared):
    client, a = shared["client"], shared["a"]
    assert client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a).status_code == 200
    assert quota.CONCURRENCY.active(ACCOUNT) == 0
    assert client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a).status_code == 200


def test_the_slot_is_released_on_failure(shared, monkeypatch):
    client, a = shared["client"], shared["a"]
    monkeypatch.setattr(app_module, "_run_one",
                        lambda *args, **kwargs: {"status": "error", "error_code": "tool_failed",
                                                 "message": "boom", "stdout": "",
                                                 "stderr": "boom", "exit_code": 1})
    assert client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a).status_code == 502
    assert quota.CONCURRENCY.active(ACCOUNT) == 0


def test_the_slot_is_released_on_timeout(shared, monkeypatch):
    client, a = shared["client"], shared["a"]
    monkeypatch.setattr(app_module, "_run_one",
                        lambda *args, **kwargs: {"status": "timeout", "timed_out": True,
                                                 "message": "the tool ran out of time",
                                                 "stdout": "", "stderr": "",
                                                 "duration_ms": 60000})
    assert client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a).status_code == 504
    assert quota.CONCURRENCY.active(ACCOUNT) == 0


def test_the_slot_is_released_when_the_view_raises(shared, monkeypatch):
    """An unhandled fault is still a way out of the view, and the slot comes back."""
    client, a = shared["client"], shared["a"]

    def explode(*args, **kwargs):
        raise RuntimeError("the tool runner fell over")

    monkeypatch.setattr(app_module, "_run_one", explode)
    with pytest.raises(RuntimeError):
        client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert quota.CONCURRENCY.active(ACCOUNT) == 0


# ---------------------------------------------------------------- the promise
def test_the_quota_refusal_names_the_quota_reset(shared):
    client, a = shared["client"], shared["a"]
    spend(ACCOUNT, 100)
    refused = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert refused.status_code == 429
    detail = refused.get_json()["error"]["detail"]
    assert detail["retry_at"] == detail["quota"]["resets_at"]
    assert detail["retry_after_seconds"] == detail["quota"]["resets_in_seconds"]
    assert refused.headers["Retry-After"] == str(detail["retry_after_seconds"])


def test_when_both_are_blocking_the_later_time_is_promised(shared):
    """The rate window is not the answer when the quota is the longer wait."""
    client, a = shared["client"], shared["a"]
    spend(ACCOUNT, 100)
    for _ in range(10):
        assert client.get("/api/whoami", headers=a).status_code == 200
    refused = client.get("/api/whoami", headers=a)
    assert refused.status_code == 429
    detail = refused.get_json()["error"]["detail"]
    codes = {cause["code"] for cause in detail["blocking"]}
    assert codes == {"rate_limited", "quota_exhausted"}
    assert detail["retry_after_seconds"] == max(c["seconds"] for c in detail["blocking"])
    assert detail["retry_after_seconds"] == detail["quota"]["resets_in_seconds"]
    assert detail["retry_at"] == detail["quota"]["resets_at"]


def test_an_attempt_before_the_promised_time_is_refused_and_at_it_succeeds(shared, monkeypatch):
    """The decisive test: the promise a 429 makes about the clock is either kept or it
    is a false promise. Nothing new is consumed between the two attempts."""
    client, a = shared["client"], shared["a"]
    # The clock the refusal reads: one wall clock, moved by the test.
    #
    # The clock is moved BEFORE the quota is spent. `spend()` consumes against
    # `limits.utcnow()`, and the request below is judged against the moved clock;
    # spending first put the hundred on the real calendar day and the request on
    # the hardcoded one, so the test passed until UTC midnight and failed after
    # it - it was measuring the machine's date, not the limiter's promise.
    base = datetime.datetime(2026, 12, 23, 23, 50, 0, tzinfo=datetime.timezone.utc)
    moved = {"now": base}
    monkeypatch.setattr(limits, "utcnow", lambda: moved["now"])
    spend(ACCOUNT, 100)

    refused = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert refused.status_code == 429
    promised = refused.get_json()["error"]["detail"]["retry_after_seconds"]
    assert promised == 600
    assert refused.get_json()["error"]["detail"]["retry_at"] == "2026-12-24T00:00:00.000Z"

    # One second before the promised time, with nothing new consumed: still refused.
    moved["now"] = base + datetime.timedelta(seconds=promised - 1)
    security.LIMITER.reset()
    early = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert early.status_code == 429
    assert early.get_json()["error"]["code"] == "quota_exhausted"

    # At the promised time: admitted.
    moved["now"] = base + datetime.timedelta(seconds=promised)
    security.LIMITER.reset()
    allowed = client.post("/api/run_tool/%s" % TOOL, json=ARGV, headers=a)
    assert allowed.status_code == 200
    assert quota.QUOTA.status(ACCOUNT, 100)["used"] == 1


# ---------------------------------------------------------------- the display
def test_the_settings_panel_and_the_admin_view_show_the_same_numbers(
        shared, admin_headers, monkeypatch):
    client, a = shared["client"], shared["a"]
    holder = client.get("/api/whoami", headers=a).get_json()["result"]
    admin = client.get("/api/admin/callers", headers=admin_headers).get_json()["result"]
    row = [item for item in admin["callers"] if item["label"] == "laptop"][0]
    for field in ("plan", "rate_limit_per_minute", "daily_quota", "max_concurrency",
                  "limits_source", "key_expires_at"):
        assert holder[field] == row[field], field
    assert holder["quota"]["limit"] == row["quota"]["limit"] == 100
    assert holder["quota"]["remaining"] == row["quota"]["remaining"]
    assert holder["quota"]["resets_at"] == row["quota"]["resets_at"]


def test_the_holder_is_told_when_the_day_resets(shared):
    client, a = shared["client"], shared["a"]
    holder = client.get("/api/whoami", headers=a).get_json()["result"]
    assert holder["quota"]["resets_at"].endswith("T00:00:00.000Z")
    assert 0 <= holder["quota"]["resets_in_seconds"] <= 86400
    assert holder["quota"]["day"] == datetime.datetime.now(
        datetime.timezone.utc).date().isoformat()


def test_the_settings_script_renders_the_numbers():
    source = open("%s/static/js/arsenal-client.js" % BASE_DIR, encoding="utf-8").read()
    for field in ("rate_limit_per_minute", "daily_quota", "resets_at", "key_expires_at"):
        assert field in source, field


# ---------------------------------------------------------------- the shape
def test_every_tool_route_declares_whether_it_is_costly():
    """``costly`` has no default: a route either runs a tool or it does not."""
    source = open("%s/app.py" % BASE_DIR, encoding="utf-8").read()
    decorators = re.findall(r"@tool_route\(([^)]*)\)", source)
    assert decorators
    for arguments in decorators:
        assert "costly=" in arguments, arguments


def test_a_caller_with_no_plan_gets_the_deployment_numbers(monkeypatch):
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "7")
    monkeypatch.setenv("ARSENAL_COSTLY_QUOTA_PER_DAY", "40")
    monkeypatch.setenv("ARSENAL_COSTLY_CONCURRENCY", "2")
    numbers = security.numbers_for(None, None)
    assert numbers["source"] == limits.SOURCE_DEPLOYMENT
    assert numbers["rate_limit_per_minute"] == 7
    assert numbers["daily_quota"] == 40
    assert numbers["max_concurrency"] == 2
