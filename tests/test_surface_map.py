"""The mapper's two rules are held by tests, not by the docstring above them.

A shape that carries a value is a leak with a friendly name. A mapper that sends a
write to see whether it is refused has changed somebody else's system to learn
something `OPTIONS` would have told it. And a host that rate limits must stop the
whole host rather than the row, because the rows after it were never asked for.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "scripts"))

import surface_map  # noqa: E402


BODY_WITH_VALUES = {
    "photos": [
        {"id": 1623585577, "userId": 12345, "email": "someone@example.org",
         "name": "A Person", "phone": "+15550001111", "lat": 40.758, "lng": -73.9855,
         "captured_at": "2023-06-01T10:00:00Z"},
    ],
    "page": 5,
    "itemsPerPage": 150,
}


def test_a_shape_never_carries_a_value():
    described = surface_map.shape(BODY_WITH_VALUES)
    text = json.dumps(described)
    for value in ("someone@example.org", "A Person", "+15550001111", "1623585577",
                  "12345", "40.758", "2023-06-01T10:00:00Z"):
        assert value not in text, "the shape leaked %r" % value
    assert described["fields"]["photos"]["kind"] == "array"
    assert described["fields"]["photos"]["len"] == 1


def test_the_shape_names_the_fields_that_would_matter():
    described = surface_map.shape(BODY_WITH_VALUES)
    identifiers, personal = surface_map.shape_findings(described)
    assert "photos[].id" in identifiers
    assert "photos[].userId" in identifiers
    assert "photos[].email" in personal
    assert "photos[].phone" in personal


def test_a_snake_case_and_a_camel_case_identifier_are_both_identifiers():
    described = surface_map.shape({"device_id": "x", "deviceId": "y", "sessionToken": "z", "slug": "abc"})
    identifiers, _ = surface_map.shape_findings(described)
    assert "device_id" in identifiers
    assert "deviceId" in identifiers
    assert "sessionToken" in identifiers
    assert "slug" not in identifiers


def test_parameters_come_from_the_query_the_placeholders_and_the_segments():
    names = surface_map.params_of(
        "https://api.example.org/2.0/photo/1623585577?userId=1&page=5&itemsPerPage=150"
    )
    classes = surface_map.param_classes(names)
    assert classes["userId"] == "identifier"
    assert classes["page"] == "page"
    assert classes["(path segment, numeric)"] == "identifier"


class FakeFetch:
    """A host that answers from a table and records every method it was asked for."""

    def __init__(self, table, allow="GET, POST", rate_limit_on=None):
        self.table = table
        self.allow = allow
        self.rate_limit_on = rate_limit_on
        self.calls = []

    def __call__(self, url, method="GET", timeout=20):
        self.calls.append((method, url))
        assert method in surface_map.READ_METHODS, "the mapper sent %s" % method
        path = surface_map.urllib.parse.urlsplit(url).path
        if self.rate_limit_on and self.rate_limit_on in path:
            return {"status": 429, "headers": {"retry-after": "60"}, "body": b"", "elapsed_ms": 1}
        if path.startswith("/__surface_map_control_"):
            return {"status": 404, "headers": {"content-type": "text/plain"}, "body": b"not found", "elapsed_ms": 1}
        entry = self.table.get(path)
        if entry is None:
            return {"status": 404, "headers": {"content-type": "text/plain"}, "body": b"not found", "elapsed_ms": 1}
        status, body = entry
        headers = {"content-type": "application/json", "allow": self.allow}
        raw = json.dumps(body).encode() if not isinstance(body, bytes) else body
        return {"status": status, "headers": headers, "body": raw, "elapsed_ms": 1}


def test_a_write_method_is_recorded_as_advertised_and_never_sent():
    fetch = FakeFetch({"/2.0/photo/": (200, BODY_WITH_VALUES)})
    result = surface_map.map_host("https://api.example.org", ["https://api.example.org/2.0/photo/"],
                                  fetch_fn=fetch, pause=0)
    # the control path is asked for first, then the row: three read methods, nothing else
    assert [m for m, _u in fetch.calls] == ["GET", "GET", "HEAD", "OPTIONS"]
    row = result["rows"][0]
    assert "POST" in row["advertised_not_exercised"]
    assert any("not sent" in note for note in row["notes"])


def test_the_host_stops_on_the_first_rate_limit_and_the_rest_are_gaps():
    table = {"/a": (200, {"x": 1}), "/b": (429, {})}
    fetch = FakeFetch(table, rate_limit_on="/b")
    urls = ["https://api.example.org/a", "https://api.example.org/b", "https://api.example.org/c"]
    result = surface_map.map_host("https://api.example.org", urls, fetch_fn=fetch, pause=0)
    assert result["stopped"], "a rate limit has to stop the host"
    assert result["rows"][-1]["untested"], "a path never asked for must be recorded as a gap"
    assert not any("example.org/c" in url for _m, url in fetch.calls)
    assert result["budget"] < 3 * 3 + 1


def test_a_row_that_cannot_be_told_from_the_control_is_not_read_as_the_path():
    fetch = FakeFetch({})
    result = surface_map.map_host("https://api.example.org", ["https://api.example.org/ghost"],
                                  fetch_fn=fetch, pause=0)
    row = result["rows"][0]
    assert "indistinguishable from the control path" in row["readable_as"]


def test_a_record_set_outranks_an_empty_set_and_an_identifier_outranks_a_slug():
    table = {
        "/records": (200, {"items": [{"id": 1}, {"id": 2}], "page": 1}),
        "/empty": (200, {"items": [], "page": 1}),
        "/by-user": (200, {"id": 1}),
        "/by-slug": (200, {"id": 1}),
    }
    fetch = FakeFetch(table)
    urls = ["https://api.example.org/by-slug?slug=abc", "https://api.example.org/empty",
            "https://api.example.org/by-user?userId=1", "https://api.example.org/records"]
    result = surface_map.map_host("https://api.example.org", urls, fetch_fn=fetch, pause=0)
    order = [item["path"] for item in result["ranked"]]
    assert order.index("/records") < order.index("/empty"), "a record set outranks an empty set"
    assert order.index("/by-user") < order.index("/by-slug"), "an identifier outranks a slug"


def test_a_transport_failure_is_a_row_and_not_a_crash():
    def broken(url, method="GET", timeout=20):
        raise RuntimeError("connection reset")

    row = surface_map.probe_path("https://api.example.org/x", fetch_fn=broken)
    assert row["get_status"] is None
    assert "no answer" in surface_map._readable(row, 404, 200)


def test_an_error_body_is_not_a_record_set():
    """A 401 carries fields too; counting them as records is how a refusal reads as a result."""
    described = surface_map.shape({"message": "Unauthorized", "code": 401, "userId": 1})
    row = {"get_status": 401, "shape": described}
    assert surface_map.body_records(described) == 1  # the shape alone cannot tell
    fetch = FakeFetch({"/guarded": (401, {"message": "Unauthorized", "code": 401})})
    result = surface_map.map_host("https://api.example.org", ["https://api.example.org/guarded"],
                                  fetch_fn=fetch, pause=0)
    row = result["rows"][0]
    assert row["records"] == 0, "a 401 body is an error body, not a record set"
    assert row["identifier_fields"] == []
    assert row["error_body_shape"]["kind"] == "object"
    assert result["ranked"][0]["score"] == 0
