"""The re-issue is the pair and the first replay, in two requests not three.

A tool that keeps no bytes of its own exchange cannot hand the container a pair, so
the engine makes one: it re-issues the recorded request once, keeps what went out and
what came back, and records that same execution as replay 1. One extra request per
finding, not two.

Three rules these controls exist for:
  * a method that is not read-only is never re-issued on its own;
  * a request rebuilt from method, URL and headers says `synthetic: true`;
  * a re-issue whose assertion cannot be read is not a failed replay.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import validation


def _finding(**overrides):
    finding = {
        "kind": "finding",
        "finding_kind": "missing_security_header",
        "title": "Missing HSTS header",
        "severity": "low",
        "target": "app.example.test",
        "fingerprint": "missing_security_header:app.example.test:hsts",
        "detail": "strict-transport-security",
        "tool": {"id": "http_security_header_scanner", "version": "1"},
        "evidence": [
            {"kind": "request", "label": "GET https://app.example.test/",
             "excerpt": "GET https://app.example.test/"},
        ],
    }
    finding.update(overrides)
    return finding


def _answer(status=200, body="no hsts here", recorded="GET / HTTP/1.1\nHost: app.example.test"):
    return {
        "status_code": status,
        "excerpt": "HTTP/1.1 %d OK\n%s" % (status, body),
        "text": body,
        "_recorded": recorded,
    }


def _send_recorder(answer=None, requests=None):
    seen = requests if requests is not None else []

    def send(request):
        seen.append(request)
        return answer if answer is not None else _answer()

    return send, seen


def test_a_validated_finding_carries_its_pair_and_one_replay():
    send, seen = _send_recorder()
    results, summary = validation.validate_findings([_finding()], send=send, allow_unstated=True)
    assert summary["requests_used"] == 1, "the re-issue is one request, not two"
    finding = results[0]
    assert finding["validation"]["state"] == validation.VALIDATED
    pair = finding["pair"]
    assert pair["pair_id"] == finding["pair_id"] == finding["request_ref"]
    assert pair["source"] == "validation_reissue"
    assert pair["state"] == "verified"
    assert len(pair["replays"]) == 1
    assert pair["replays"][0]["matched"] is True
    assert pair["assertion"]["field"] == "status_code"
    assert pair["assertion"]["observed"] == 200
    assert finding["replay_mode"] == "auto"


def test_a_rebuilt_request_is_marked_synthetic():
    """The tool recorded no bytes, so the pair must not claim to be the wire."""
    send, _seen = _send_recorder()
    results, _summary = validation.validate_findings([_finding()], send=send, allow_unstated=True)
    pair = results[0]["pair"]
    assert pair["request"]["synthetic"] is True


def test_a_recorded_request_is_not_synthetic():
    finding = _finding(evidence=[{"kind": "request", "label": "as sent",
                                  "excerpt": "GET / HTTP/1.1\nHost: app.example.test"}])
    send, _seen = _send_recorder()
    results, _summary = validation.validate_findings([finding], send=send, allow_unstated=True)
    assert results[0]["pair"]["request"]["synthetic"] is False


def test_a_finding_the_re_issue_does_not_confirm_still_carries_the_exchange():
    """The pair is complete and unverified: we have the exchange, the thing is gone."""
    send, _seen = _send_recorder(_answer(body="strict-transport-security: max-age=31536000"))
    results, _summary = validation.validate_findings(
        [_finding(finding_kind="missing_security_header",
                  detail="strict-transport-security",
                  title="Missing HSTS header")], send=send, allow_unstated=True)
    finding = results[0]
    # The header is present in the answer, so the absence the finding claimed is gone.
    assert finding["validation"]["state"] == validation.NOT_VALIDATED
    assert finding["pair"]["state"] == "unverified"
    assert finding["pair"]["replays"] == []


def test_a_write_method_is_never_re_issued_on_its_own():
    finding = _finding(evidence=[{"kind": "request", "label": "POST /orders",
                                  "excerpt": "POST /orders HTTP/1.1\nHost: app.example.test"}])
    send, seen = _send_recorder()
    results, summary = validation.validate_findings([finding], send=send, allow_unstated=True)
    assert seen == [], "a POST must not be sent without confirmation"
    assert summary["requests_used"] == 0
    out = results[0]
    assert out["validation"]["state"] == validation.COULD_NOT_VALIDATE
    assert out["validation"]["reason"] == validation.MANUAL_REPLAY
    assert out["replay_mode"] == "manual"
    assert "replay_mode: manual" in out["validation"]["detail"]


def test_get_and_head_still_go_on_their_own():
    for method in ("GET", "HEAD"):
        finding = _finding(evidence=[{"kind": "request", "label": "%s /" % method,
                                      "excerpt": "%s / HTTP/1.1\nHost: app.example.test" % method}])
        send, seen = _send_recorder()
        _results, summary = validation.validate_findings([finding], send=send, allow_unstated=True)
        assert len(seen) == 1, method
        assert summary["requests_used"] == 1


def test_the_pair_is_json_serialisable_with_the_rest_of_the_finding():
    send, _seen = _send_recorder()
    results, _summary = validation.validate_findings([_finding()], send=send, allow_unstated=True)
    assert json.loads(json.dumps(results[0]))["pair"]["pair_id"]
