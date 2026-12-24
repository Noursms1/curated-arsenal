# -*- coding: utf-8 -*-
"""The three gates: shared secret, rate limits, and no leakage on denial."""
from __future__ import annotations

import json

import pytest

from engine import contract, security
from engine.engagements import EngagementStore, build_engagement

from conftest import PROGRAM, SCOPE_HOST, TEST_KEY


def test_authenticate_requires_a_usable_key_store(key_store):
    with pytest.raises(security.ApiDenied) as denied:
        security._authenticate(None)
    assert denied.value.http_status == 503
    assert denied.value.detail["reason"] == "api_key_store_missing"


def test_rate_limiter_allows_up_to_the_limit_then_blocks():
    limiter = security.RateLimiter(window_seconds=60)
    assert limiter.hit("bucket", 2)[0] is True
    assert limiter.hit("bucket", 2)[0] is True
    allowed, remaining, retry_after = limiter.hit("bucket", 2)
    assert allowed is False
    assert remaining == 0
    assert retry_after >= 1


def test_rate_limiter_is_per_bucket():
    limiter = security.RateLimiter(window_seconds=60)
    assert limiter.hit("a", 1)[0] is True
    assert limiter.hit("a", 1)[0] is False
    assert limiter.hit("b", 1)[0] is True


def test_rate_limiter_window_expires():
    limiter = security.RateLimiter(window_seconds=10)
    assert limiter.hit("a", 1, now=100.0)[0] is True
    assert limiter.hit("a", 1, now=105.0)[0] is False
    assert limiter.hit("a", 1, now=111.0)[0] is True


def test_rate_limiter_reset():
    limiter = security.RateLimiter()
    limiter.hit("a", 1)
    limiter.reset()
    assert limiter.hit("a", 1)[0] is True


def _call(store, caller="key:abc"):
    return security.ApiCall(
        scan_id=contract.new_scan_id(),
        started_at=contract.utc_now(),
        caller_id=caller,
        authenticated=True,
        engagements=store,
    )


def test_authorize_records_the_program_and_matched_entry(store):
    call = _call(store)
    authorization = call.authorize(PROGRAM, SCOPE_HOST)
    assert authorization.program == PROGRAM
    assert call.authorization.as_dict() == {
        "program": PROGRAM,
        "program_name": "Test Program",
        "scope_entry": SCOPE_HOST,
        "scope_entry_type": "exact",
        "verification": "verified",
        "verified_against": "%s.json" % PROGRAM,
        "source": "engagement",
        "source_detail": "manual",
        "scope_stored_at": "2026-12-15T12:00:00.000Z",
        "attested_by": None,
        "rule_attestation": None,
        "scope_mode": None,
        "asset": None,
    }


def test_authorize_raises_scope_denied_without_leaking(store):
    call = _call(store)
    with pytest.raises(security.ApiDenied) as denied:
        call.authorize(PROGRAM, "elsewhere.test")
    assert denied.value.http_status == 403
    assert denied.value.code == "scope_denied"
    assert SCOPE_HOST not in denied.value.message
    assert denied.value.detail["reason"] == "not_in_scope"


def test_authorize_attests_an_unregistered_program(store):
    call = _call(store)
    call.key_label = "test-caller"
    authorization = call.authorize(
        "unknown-program", SCOPE_HOST, SCOPE_HOST, allow_attested=True
    )
    assert authorization.verification == "attested"
    assert call.authorization.attested_by == "test-caller"


def test_authorize_refuses_without_credentials_or_a_stored_file(store):
    call = _call(store)
    with pytest.raises(security.ApiDenied) as denied:
        call.authorize("unknown-program", SCOPE_HOST)
    assert denied.value.http_status == 403
    assert denied.value.detail["reason"] == "hackerone_credentials_required"


def test_authorize_requires_a_declaration_when_attested(store):
    call = _call(store)
    with pytest.raises(security.ApiDenied) as denied:
        call.authorize("unknown-program", SCOPE_HOST, allow_attested=True)
    assert denied.value.http_status == 400
    assert denied.value.detail["reason"] == "scope_entry_required"


def test_authorize_enforces_the_per_program_limit(tmp_path):
    store = EngagementStore(str(tmp_path / "tight"))
    store.save(
        build_engagement(
            program="tight", assets=["a.test"], rate_limit_per_minute=1
        )
    )
    _call(store).authorize("tight", "a.test")
    with pytest.raises(security.ApiDenied) as denied:
        _call(store).authorize("tight", "a.test")
    assert denied.value.http_status == 429
    assert denied.value.code == "rate_limited"
    assert denied.value.headers["Retry-After"]


def test_one_request_hits_the_program_limit_once(store):
    call = _call(store)
    call.authorize(PROGRAM, SCOPE_HOST)
    call.authorize(PROGRAM, SCOPE_HOST)  # same request, second target
    assert PROGRAM in call.authorized_programs


def test_caller_buckets_are_separate(store):
    _call(store, caller="key:one").authorize(PROGRAM, SCOPE_HOST)
    second = _call(store, caller="key:two")
    second.authorize(PROGRAM, SCOPE_HOST)
    assert second.authorization is not None


def test_deny_payload_carries_no_secret():
    from app import app

    call = _call(store=None)
    with app.app_context():
        response = call.deny(security.ApiDenied("unauthorized", "Missing API key.", 401,
                                       party=security.APP_GUARD))
        body = response.get_data(as_text=True)
    assert TEST_KEY not in body
    payload = json.loads(body)
    assert payload["status"] == "denied"
    assert payload["error"]["code"] == "unauthorized"
    assert payload["scan_id"].startswith("scan_")


def test_global_limit_reads_the_environment(monkeypatch):
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "7")
    assert security.global_limit() == 7
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "not a number")
    assert security.global_limit() == security.DEFAULT_GLOBAL_LIMIT


# ------------------------------------------------- the caller's address
# A caller can send any header list it likes, so the bucket a rate limit counts
# against has to come from a value the caller did not choose: the one the
# nearest proxy appended, or the platform's own record of the request.

def test_client_ip_reads_the_value_a_proxy_appended():
    from app import app

    with app.test_request_context(
        "/", headers={"X-Forwarded-For": "203.0.113.9, 198.51.100.7"}
    ):
        assert security.client_ip() == "198.51.100.7"


def test_client_ip_reads_the_platform_header_when_nothing_sets_forwarded_for():
    from app import app

    with app.test_request_context(
        "/", headers={"X-Vercel-Forwarded-For": "198.51.100.7"}
    ):
        assert security.client_ip() == "198.51.100.7"


def test_client_ip_falls_back_to_the_socket_address():
    from app import app

    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "192.0.2.44"}):
        assert security.client_ip() == "192.0.2.44"


def test_a_caller_cannot_choose_its_rate_limit_bucket(client, monkeypatch):
    """Rotating the value a caller writes in front of the proxy's one changes
    nothing: every request lands in the same bucket and the limit still holds."""
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "1")  # open routes: 4
    for index in range(4):
        response = client.get(
            "/api/health",
            headers={"X-Forwarded-For": "10.0.0.%d, 198.51.100.7" % index},
        )
        assert response.status_code == 200, response.get_data(as_text=True)
    blocked = client.get(
        "/api/health", headers={"X-Forwarded-For": "10.0.0.99, 198.51.100.7"}
    )
    assert blocked.status_code == 429
    # A different address is a different bucket, so the limit is per address
    # rather than one counter for the deployment.
    other = client.get(
        "/api/health", headers={"X-Forwarded-For": "10.0.0.99, 203.0.113.5"}
    )
    assert other.status_code == 200
