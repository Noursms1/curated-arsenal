# -*- coding: utf-8 -*-
"""The observation loop: one read-only replay, or a refusal with a reason.

The loop is the smallest thing the product can stand on, so these tests are
about the edges: what it refuses before sending, what it records when it does
send, and what the verdict may and may not become afterwards.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import claims, loop, pins, reasons  # noqa: E402

PROFILE = {
    "handle": "wolt",
    "automation": {"state": "allowed", "quote": "Automated testing is allowed."},
    "identification": [{"state": "stated", "quote": "X-HackerOne-Research",
                        "section": "Rules"}],
    "ineligible": [],
}
ASSETS = [{"type": "exact", "value": "in-scope.test"}]


def reproduction(**overrides):
    fields = dict(submission_id="sub-1", program="wolt", target="https://in-scope.test/search?q=zqx",
                  class_id="hardcoded_secret", claim="the response carries a secret-shaped value",
                  observed_when={"kind": "body_contains", "value": "zqx"})
    fields.update(overrides)
    return loop.reproduction(**fields)


def previous():
    return claims.first("sub-1", pins=pins.collect(entry="wolt",
                                                   evidence=pins.evidence_set()),
                        at="2026-12-23T18:00:00Z", engine_version="e1")


def observe(rep=None, *, send=None, profile=PROFILE, **overrides):
    fields = dict(profile=profile, assets=ASSETS, policy_text="Automated testing is allowed.",
                  policy_source="hackerone", scope_source="hackerone-scope", reader="agent",
                  rate_limit_per_minute=6, declared_header="X-HackerOne-Research",
                  alias="nour", send=send or (lambda request: {"status": 200, "headers": {},
                                                                "body": b"hello zqx"}),
                  sleep=lambda seconds: None, at="2026-12-23T18:00:00Z")
    fields.update(overrides)
    return loop.observe(rep or reproduction(), previous=previous(), **fields)


def test_one_read_only_replay_moves_the_verdict_to_supported():
    result = observe()
    assert result["run"]["status"] == "completed"
    assert result["run"]["request_count"] == 1
    assert result["observation"]["outcome"] == claims.OBSERVED
    assert result["verdict"]["state"] == claims.SUPPORTED
    assert result["verdict"]["link"]["run_id"] == result["run"]["run_id"]
    assert claims.verify(result["verdict"]) == []
    assert pins.missing(result["pins"]) == []


def test_the_verdict_pins_the_evidence_it_judged():
    result = observe()
    assert result["verdict"]["pins"]["evidence_set"] == pins.evidence_set([result["run"]["run_id"]])
    assert result["verdict"]["pins"]["policy_snapshot"] == result["policy_snapshot"]["snapshot_id"]
    assert result["verdict"]["pins"]["scope_snapshot"] == result["scope_snapshot"]["snapshot_id"]


def test_a_reproduction_that_would_change_the_target_is_refused_before_anything_is_sent():
    with pytest.raises(loop.ReproductionInvalid) as refused:
        reproduction(method="POST")
    assert "effect_not_read_only" in str(refused.value)


def test_a_reproduction_with_a_body_is_not_a_read():
    with pytest.raises(loop.ReproductionInvalid):
        reproduction(method="GET", headers={"content-type": "text/plain"}, body="x")


def test_automation_not_stated_refuses_the_run_and_sends_nothing():
    sent = []
    profile = dict(PROFILE, automation={"state": "not_stated"})
    result = observe(profile=profile, send=lambda request: sent.append(request) or {})
    assert sent == []
    assert result["run"]["status"] == "refused"
    assert result["run"]["refusal"]["reason"] == "automation_not_stated"
    assert result["verdict"]["state"] == claims.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == "run_refused"


def test_an_identification_requirement_that_cannot_be_met_refuses_the_run():
    result = observe(declared_header=None, alias=None)
    assert result["run"]["refusal"]["reason"] == "identification_unmet"
    assert result["run"]["request_count"] == 0


def test_a_header_the_policy_does_not_name_is_refused():
    result = observe(declared_header="X-Not-It", alias="nour")
    assert result["run"]["refusal"]["reason"] == "identification_unmet"


def test_the_identification_header_the_policy_names_is_sent():
    seen = {}

    def send(request):
        seen.update(request)
        return {"status": 200, "headers": {}, "body": b"hello zqx"}

    observe(send=send)
    assert seen["headers"]["X-HackerOne-Research"] == "nour"


def test_no_rate_ceiling_means_no_run():
    result = observe(rate_limit_per_minute=None)
    assert result["run"]["refusal"]["reason"] == "rate_ceiling_unknown"


def test_the_wait_under_the_ceiling_is_measured_and_recorded():
    waits = []
    result = observe(sleep=waits.append)
    assert waits == [10.0]
    assert result["run"]["timing"]["waited_seconds"] == 10.0


def test_a_target_outside_the_scope_is_ineligible_and_the_verdict_stays_undetermined():
    result = observe(assets=[{"type": "exact", "value": "other.test"}])
    assert result["admissibility"]["state"] == "ineligible"
    assert result["verdict"]["state"] == claims.CANNOT_DETERMINE
    assert result["verdict"]["state"] != claims.NOT_SUPPORTED


def test_an_excluded_class_is_ineligible_with_the_policys_own_words():
    profile = dict(PROFILE, ineligible=[{"quote": "Exposed version-control or environment file",
                                         "section": "Out of scope"}])
    result = observe(reproduction(class_id="exposed_file",
                                  observed_when={"kind": "body_contains", "value": "zqx"}),
                     profile=profile)
    assert result["admissibility"]["state"] == "ineligible"
    assert result["admissibility"]["quote"] == "Exposed version-control or environment file"
    assert result["run"]["request_count"] == 0


def test_a_completed_run_that_observed_nothing_is_not_unsupported():
    result = observe(send=lambda request: {"status": 200, "headers": {}, "body": b"nothing"})
    assert result["verdict"]["state"] == claims.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == "observation_absent"


def test_unsupported_needs_the_contradiction_the_reproduction_declared_in_advance():
    rep = reproduction(class_id="open_redirect",
                       observed_when={"kind": "status_is", "value": 302},
                       contradicted_when={"kind": "status_is", "value": 404})
    result = observe(rep, send=lambda request: {"status": 404, "headers": {}, "body": b"gone"})
    assert result["verdict"]["state"] == claims.NOT_SUPPORTED
    assert result["verdict"]["contradiction"]["status"] == 404


def test_a_failed_exchange_is_a_recorded_outcome_not_an_exception():
    def send(request):
        raise ConnectionError("the target did not answer")

    result = observe(send=send)
    assert result["run"]["status"] == "failed"
    assert result["run"]["refusal"]["reason"] == "request_failed"
    assert result["verdict"]["state"] == claims.CANNOT_DETERMINE


def test_secrets_in_the_response_are_masked_before_the_record_is_written():
    body = b"hello zqx token=abcdefghijklmnopqrstuvwxyz012345"
    result = observe(send=lambda request: {"status": 200, "headers": {}, "body": body})
    assert "abcdefghijklmnopqrstuvwxyz012345" not in result["run"]["response"]["body_excerpt"]
    assert result["run"]["redactions"]


def test_the_default_sender_sends_one_request_to_a_real_server():
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["path"] = self.path
            seen["header"] = self.headers.get("X-HackerOne-Research")
            body = b"hello zqx"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        rep = reproduction(target="http://127.0.0.1:%d/search?q=zqx" % port)
        result = loop.observe(
            rep, previous=previous(), profile=PROFILE,
            assets=[{"type": "exact", "value": "127.0.0.1"}],
            policy_text="Automated testing is allowed.", policy_source="hackerone",
            scope_source="hackerone-scope", reader="agent", rate_limit_per_minute=6,
            declared_header="X-HackerOne-Research", alias="nour", send=None,
            sleep=lambda seconds: None, at="2026-12-23T18:00:00Z")
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert seen["path"] == "/search?q=zqx"
    assert seen["header"] == "nour"
    assert result["run"]["request_count"] == 1
    assert result["verdict"]["state"] == claims.SUPPORTED


def test_a_matcher_that_cannot_evidence_the_class_is_refused_before_anything_runs():
    """An HTML page is not an exposed file, and a body marker is not a redirect."""
    with pytest.raises(loop.ReproductionInvalid) as refused:
        reproduction(class_id="open_redirect",
                     observed_when={"kind": "body_contains", "value": "zqx"})
    assert "observation_not_of_this_class" in str(refused.value)


def test_a_class_that_cannot_tell_its_positive_from_an_unrelated_page_needs_a_control():
    rep = reproduction(class_id="exposed_file",
                       observed_when={"kind": "body_contains", "value": "zqx"})
    result = observe(rep)
    assert result["run"]["status"] == "completed"
    assert result["verdict"]["state"] == claims.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == "control_absent"


def test_a_control_that_matches_too_leaves_the_verdict_undetermined():
    rep = reproduction(class_id="exposed_file",
                       observed_when={"kind": "body_contains", "value": "zqx"})
    control = reproduction(target="https://in-scope.test/search?q=not-there",
                           class_id="exposed_file",
                           observed_when={"kind": "body_contains", "value": "zqx"})
    result = observe(rep, control=control)
    assert result["verdict"]["state"] == claims.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == "control_matched"


def test_a_control_that_does_not_match_supports_the_verdict_with_two_runs():
    rep = reproduction(class_id="exposed_file",
                       observed_when={"kind": "body_contains", "value": "zqx"})
    control = reproduction(target="https://in-scope.test/search?q=not-there",
                           class_id="exposed_file",
                           observed_when={"kind": "body_contains", "value": "zqx"})

    def send(request):
        body = b"hello zqx" if request["url"].endswith("q=zqx") else b"not found"
        return {"status": 200, "headers": {}, "body": body}

    result = observe(rep, control=control, send=send)
    assert result["verdict"]["state"] == claims.SUPPORTED
    assert result["control_run"]["status"] == "completed"
    assert result["verdict"]["pins"]["evidence_set"] == pins.evidence_set(
        [result["run"]["run_id"], result["control_run"]["run_id"]])
