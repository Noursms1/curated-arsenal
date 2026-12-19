"""The two-account authorization class: pass, divergence, and the refusal."""

import json

from engine import authorization


def _session(label, authenticated=True, marker="Account"):
    return {
        "label": label,
        "headers": {"Cookie": "%s=1" % label},
        "verified": {
            "authenticated": authenticated,
            "url": "https://example.test/account/profile.html",
            "status": 200,
            "marker": marker,
        },
    }


def _answers(table):
    def fetch(url, headers):
        cookie = (headers or {}).get("Cookie") or ""
        key = cookie.split("=")[0] if cookie else "anonymous"
        status, body = table[key]
        return {"status": status, "body": body, "bytes": len(body)}

    return fetch


def test_a_scoped_object_is_a_clean_negative_with_three_answers():
    planned = authorization.plan(
        "https://example.test/objects/1",
        _session("owner"),
        _session("other"),
        marker="arsenal-marker",
    )
    assert planned["state"] == "ready"
    fetch = _answers(
        {
            "owner": (200, "object 1 arsenal-marker"),
            "other": (404, "not found"),
            "anonymous": (401, "sign in"),
        }
    )
    result = authorization.run(planned, fetch, {"owner": _session("owner"), "other": _session("other")})
    assert result["state"] == "clean"
    assert result["findings"] == []
    assert [probe["status"] for probe in result["probes"]] == [200, 404, 401]
    assert result["requests_sent"] == 3


def test_a_second_account_reading_the_object_is_a_divergence_with_its_proof():
    planned = authorization.plan(
        "https://example.test/objects/1",
        _session("owner"),
        _session("other"),
        marker="arsenal-marker",
    )
    fetch = _answers(
        {
            "owner": (200, "object 1 arsenal-marker"),
            "other": (200, "object 1 arsenal-marker"),
            "anonymous": (401, "sign in"),
        }
    )
    result = authorization.run(planned, fetch, {"owner": _session("owner"), "other": _session("other")})
    assert result["state"] == "diverged"
    finding = result["findings"][0]
    assert finding["probe"] == "other"
    assert finding["confidence"] == "marker"
    assert finding["proof"]["owner"]["status"] == 200
    assert finding["proof"]["other"]["status"] == 200


def test_an_unverified_second_session_is_refused_rather_than_guessed():
    planned = authorization.plan(
        "https://example.test/objects/1",
        _session("owner"),
        _session("other", authenticated=False),
        marker="arsenal-marker",
    )
    assert planned["state"] == "refused"
    assert "not verified" in planned["reason"]
    result = authorization.run(planned, _answers({}), {})
    assert result["state"] == "refused"
    assert result["requests_sent"] == 0
    assert result["findings"] == []


def test_an_owner_that_cannot_see_the_object_leaves_the_answers_unproven():
    planned = authorization.plan(
        "https://example.test/objects/1",
        _session("owner"),
        _session("other"),
        marker="arsenal-marker",
    )
    fetch = _answers(
        {
            "owner": (404, "not found"),
            "other": (404, "not found"),
            "anonymous": (401, "sign in"),
        }
    )
    result = authorization.run(planned, fetch, {"owner": _session("owner"), "other": _session("other")})
    assert result["state"] == "unproven"
    assert result["findings"] == []
    assert "not shown to exist" in result["reason"]


def test_a_200_that_does_not_carry_the_marker_is_not_read_as_a_finding():
    planned = authorization.plan(
        "https://example.test/objects/1",
        _session("owner"),
        _session("other"),
        marker="arsenal-marker",
    )
    fetch = _answers(
        {
            "owner": (200, "object 1 arsenal-marker"),
            "other": (200, "<html>please sign in</html>"),
            "anonymous": (401, "sign in"),
        }
    )
    result = authorization.run(planned, fetch, {"owner": _session("owner"), "other": _session("other")})
    assert result["state"] == "clean"
    assert result["findings"] == []
