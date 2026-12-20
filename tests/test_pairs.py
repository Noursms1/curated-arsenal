"""The pair on the run path: built from the exchange the tool actually kept.

The container can only demand a pair where a pair is possible. These controls run
the two halves of that rule: a family that keeps the wire gets a complete pair
before the gate sees it, and a family that keeps a summary is not demoted for
lacking something it never recorded.
"""

from engine import container


def _cors_row(**extra):
    """A CORS probe as it reaches the adapter: baseline exchange, then the probe."""
    row = {
        "kind": "finding",
        "finding_kind": "cors_misconfiguration",
        "title": "CORS allows any origin with credentials",
        "severity": "high",
        "method": "GET",
        "url": "https://app.example.test/api/me",
        "evidence": [
            {"kind": "request", "label": "baseline request",
             "excerpt": "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\n\r\n"},
            {"kind": "response", "label": "baseline response",
             "excerpt": "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.example.test\r\n"},
            {"kind": "request", "label": "probe request",
             "excerpt": "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nOrigin: https://evil.test\r\n\r\n"},
            {"kind": "response", "label": "probe response",
             "excerpt": "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://evil.test\r\n"
                        "Access-Control-Allow-Credentials: true\r\n"},
        ],
    }
    row.update(extra)
    return row


def test_a_family_that_kept_the_wire_gets_its_pair_before_the_gate():
    row = _cors_row()
    # Before the pair exists the row may not be promoted: the proof is available
    # and a finding that leaves it behind is a claim.
    assert container.has_exchange(row["evidence"]) is True
    assert container.is_promotable(row) is False

    attached = container.attach_pair(row, scan_id="scan_1", tool_id="cors_misconfig_probe",
                                     tool_version="1", captured_at="2026-12-20T00:00:00Z")
    pair = attached["pair"]
    assert container.pair_complete(pair)
    assert attached["pair_id"] == pair["pair_id"] == attached["request_ref"]
    assert container.is_promotable(attached) is True
    # It proves the finding, not the control: the last exchange is the probe.
    import base64

    request = base64.b64decode(pair["request"]["raw"]).decode("utf-8")
    assert "Origin: https://evil.test" in request
    response = base64.b64decode(pair["response"]["raw"]).decode("utf-8")
    assert "Access-Control-Allow-Credentials: true" in response
    assert pair["response"]["status"] == 200
    assert pair["assertion"] == {"field": "status_code", "observed": 200,
                                 "kind": "cors_misconfiguration"}
    assert pair["state"] == "unverified"
    assert pair["source"] == "tool_evidence"
    assert pair["scan_id"] == "scan_1"


def test_the_gate_demotes_a_recorded_exchange_that_arrived_without_its_pair():
    out = container.split([_cors_row()])
    assert out["findings"] == []
    demoted = out["diagnostics"][0]
    assert demoted["kind"] == "diagnostic"
    assert demoted["demoted"] == "no_pair_for_recorded_exchange"
    # It stays visible, with a sentence, so a run can say what it dropped and why.
    assert demoted["message"].startswith("not counted as a finding")
    assert demoted["title"] in demoted["message"]


def test_a_summary_where_the_response_belongs_is_not_an_exchange():
    """idor_test keeps the request and a list of ids: half an exchange, no pair."""
    row = {
        "kind": "finding",
        "finding_kind": "brute_force_idor",
        "title": "Object-level authorisation missing",
        "evidence": [
            {"kind": "request", "label": "GET /items/1",
             "excerpt": "GET /items/1 HTTP/1.1\nHost: app.example.test"},
            {"kind": "response", "label": "brute-forced ids", "excerpt": "1, 2, 3"},
        ],
    }
    assert container.looks_like_request_line(row["evidence"][0]) is True
    assert container.looks_like_status_line(row["evidence"][1]) is False
    assert container.has_exchange(row["evidence"]) is False
    assert container.attach_pair(row) is row
    assert container.is_promotable(row) is True


def test_a_finding_with_no_exchange_at_all_is_judged_as_before():
    """A manifest audit never touches a target; the gate must not ask it to."""
    row = {
        "kind": "finding",
        "finding_kind": "exported_activity",
        "title": "Exported activity is not protected",
        "evidence": [{"kind": "output", "label": "AndroidManifest.xml",
                      "excerpt": "android:exported=\"true\""}],
    }
    assert container.has_exchange(row["evidence"]) is False
    assert container.is_promotable(row) is True
    kept = container.split([row])["findings"]
    assert [item["title"] for item in kept] == [row["title"]]


def test_two_classes_on_one_endpoint_do_not_share_a_pair():
    base = {"method": "GET", "url": "https://app.example.test/search", "param": "q",
            "assertion_field": "status_code"}
    xss = dict(base, finding_kind="reflected_xss")
    sqli = dict(base, finding_kind="sql_injection")
    assert container.pair_id("scan_1", xss) != container.pair_id("scan_1", sqli)
    # The same class on the same endpoint is the same pair, whatever the data said.
    assert container.pair_id("scan_1", xss) == container.pair_id("scan_2", dict(xss))


def test_a_capped_excerpt_is_labelled_rather_than_passed_off_as_raw():
    long_response = "HTTP/1.1 200 OK\r\n" + ("X" * container.EXCERPT_CAP)
    row = _cors_row()
    row["evidence"][-1] = {"kind": "response", "label": "probe response",
                           "excerpt": long_response}
    pair = container.attach_pair(row, scan_id="scan_1")["pair"]
    assert pair["response"]["truncated"] is True
    assert pair["request"]["truncated"] is False


def test_attaching_twice_keeps_the_first_pair():
    once = container.attach_pair(_cors_row(), scan_id="scan_1")
    twice = container.attach_pair(once, scan_id="scan_2")
    assert twice["pair"]["scan_id"] == "scan_1"
    assert twice["pair_id"] == once["pair_id"]


def test_a_not_result_never_gets_a_pair():
    row = _cors_row(kind="not_result")
    assert container.attach_pair(row).get("pair") is None
