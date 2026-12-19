"""The marked-data class: pass, divergence, and the refusals that keep silence honest."""

from engine import marked_data

MARKER = "arsenal-0a1b2c3d4e5f"


def _placement(body=MARKER, status=200):
    return {
        "url": "https://example.test/account/profile",
        "headers": {"Cookie": "owner=1"},
        "status": status,
        "body": body,
    }


def _fetch(table):
    def fetch(url, headers):
        status, body = table.get(url, (404, ""))
        return {"status": status, "body": body, "bytes": len(body)}

    return fetch


def test_a_marker_that_stays_where_it_belongs_is_a_clean_result():
    planned = marked_data.plan(
        MARKER,
        _placement(),
        [
            {"name": "second account view", "url": "https://example.test/other/profile"},
            {"name": "public page", "url": "https://example.test/public"},
        ],
    )
    assert planned["state"] == "ready"
    result = marked_data.run(
        planned,
        _fetch(
            {
                "https://example.test/other/profile": (200, "nothing of ours here"),
                "https://example.test/public": (200, "welcome"),
            }
        ),
    )
    assert result["state"] == "clean"
    assert result["findings"] == []
    assert result["requests_sent"] == 2


def test_a_marker_in_another_identity_view_is_a_finding_with_its_body():
    planned = marked_data.plan(
        MARKER,
        _placement(),
        [{"name": "second account view", "url": "https://example.test/other/profile"}],
    )
    result = marked_data.run(
        planned,
        _fetch({"https://example.test/other/profile": (200, "profile: " + MARKER)}),
    )
    assert result["state"] == "diverged"
    finding = result["findings"][0]
    assert finding["marker"] == MARKER
    assert finding["class"] == marked_data.CLASS_ID
    assert MARKER in finding["evidence"]


def test_a_marker_that_was_never_placed_refuses_instead_of_sweeping():
    planned = marked_data.plan(
        MARKER,
        _placement(body="no marker in this response"),
        [{"name": "public page", "url": "https://example.test/public"}],
    )
    assert planned["state"] == "refused"
    assert "does not carry the marker back" in planned["reason"]
    result = marked_data.run(planned, _fetch({}))
    assert result["state"] == "refused"
    assert result["requests_sent"] == 0


def test_a_credential_shaped_marker_is_refused():
    planned = marked_data.plan(
        "sk_live_abc123",
        _placement(body="sk_live_abc123"),
        [{"name": "public page", "url": "https://example.test/public"}],
    )
    assert planned["state"] == "refused"
    assert "must never look like a credential" in planned["reason"]


def test_a_placement_that_did_not_succeed_is_not_a_placement():
    planned = marked_data.plan(
        MARKER,
        _placement(status=500),
        [{"name": "public page", "url": "https://example.test/public"}],
    )
    assert planned["state"] == "refused"
    assert "not recorded as placed" in planned["reason"]


def test_the_generated_marker_has_the_shape_the_class_accepts():
    marker = marked_data.make_marker()
    assert marker.startswith("arsenal-")
    planned = marked_data.plan(
        marker,
        _placement(body="stored: " + marker),
        [{"name": "export", "url": "https://example.test/export.csv"}],
    )
    assert planned["state"] == "ready"
