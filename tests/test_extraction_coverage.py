# -*- coding: utf-8 -*-
"""Extraction reads every source the page carries, and says what it did not read.

Two fetched JavaScript bundles, 45,992 and 901,331 bytes, contained no api or
gateway host at all, while the same page's HTML carried nine references to one
host in body attributes - `data-esiurl`, `data-validate-basket`,
`data-search-suggestion-endpoint`. Extraction that reads only the JavaScript
would have reported that page as having no surface, and nothing in the report
would have said the hosts were sitting in the HTML it had already fetched.

So: every source is read - the page, its attributes, its inline scripts, the
JSON it embeds, its forms, its manifest and its bundles - and each source's
coverage is recorded by bytes and by type. Nothing found while a source went
unread is `cannot_determine`, not a clean zero.
"""
from __future__ import annotations

import json

from engine.sources import endpoints, http, states


def _answer(url, body, status=200, state=None, detail=""):
    return http.Answer(
        url=url,
        state=state or states.ANSWERED,
        status=status,
        body=body,
        headers={},
        final_url=url,
        detail=detail,
    )


def _patch(monkeypatch, page, bundle=None, manifest=None):
    """Serve one page, one bundle and one manifest, and nothing else."""

    def fake_fetch(url, **kwargs):
        if url.endswith(".js"):
            return bundle or _answer(url, "", status=404, state=states.COULD_NOT_ASK,
                                     detail="HTTP 404")
        if url.endswith(".webmanifest") or url.endswith("manifest.json"):
            return manifest or _answer(url, "", status=404, state=states.COULD_NOT_ASK,
                                       detail="HTTP 404")
        return page

    monkeypatch.setattr(endpoints.http, "fetch", fake_fetch)


def _coverage(result, source):
    for row in result["coverage"]:
        if row["source"] == source:
            return row
    raise AssertionError("no coverage row for %s in %r" % (source, result["coverage"]))


def test_a_host_named_only_in_data_attributes_is_found(monkeypatch):
    """The Dyson shape: the bundles name nothing, the attributes name the host."""
    page = _answer(
        "https://www.example.test/",
        '<html><body>'
        '<div data-esiurl="https://api.example.test/v1/basket"'
        '     data-validate-basket="https://api.example.test/v1/basket/validate"'
        '     data-search-suggestion-endpoint="/api/v1/suggest">'
        'shop</div>'
        '<script src="/static/app.js"></script>'
        '</body></html>',
    )
    bundle = _answer("https://www.example.test/static/app.js", "console.log('no hosts here')")
    _patch(monkeypatch, page, bundle=bundle)

    result = endpoints.extract("www.example.test")

    values = [entry["value"] for entry in result["endpoints"]]
    assert "https://api.example.test/v1/basket" in values
    # A relative path in a data- attribute is the case the old reader missed:
    # href/src/action were the only attributes it looked at.
    assert "/api/v1/suggest" in values
    assert any(entry["host"] == "api.example.test" for entry in result["endpoints"])
    row = _coverage(result, "html_attributes")
    assert row["state"] == states.ANSWERED
    assert row["bytes"] > 0
    assert row["hosts"] == 1
    assert result["state"] == states.ANSWERED


def test_a_path_named_only_in_an_inline_script_is_found(monkeypatch):
    page = _answer(
        "https://www.example.test/",
        '<html><body><script>var cfg = {api: "/api/v2/orders", gw: "https://gw.example.test/x"};'
        '</script></body></html>',
    )
    _patch(monkeypatch, page)

    result = endpoints.extract("www.example.test")

    values = [entry["value"] for entry in result["endpoints"]]
    assert "/api/v2/orders" in values
    assert "https://gw.example.test/x" in values
    row = _coverage(result, "inline_scripts")
    assert row["state"] == states.ANSWERED
    assert row["bytes"] > 0


def test_a_host_named_only_in_embedded_json_is_found(monkeypatch):
    document = {"props": {"pageProps": {"endpoints": ["https://api.example.test/graphql"]}}}
    page = _answer(
        "https://www.example.test/",
        '<html><body><script id="__NEXT_DATA__" type="application/json">%s</script>'
        '</body></html>' % json.dumps(document),
    )
    _patch(monkeypatch, page)

    result = endpoints.extract("www.example.test")

    assert any(entry["value"] == "https://api.example.test/graphql"
               for entry in result["endpoints"])
    row = _coverage(result, "embedded_json")
    assert row["state"] == states.ANSWERED
    assert row["bytes"] == len(json.dumps(document))


def test_a_host_named_only_in_the_manifest_is_found(monkeypatch):
    page = _answer(
        "https://www.example.test/",
        '<html><head><link rel="manifest" href="/site.webmanifest"></head>'
        '<body>shop</body></html>',
    )
    manifest = _answer(
        "https://www.example.test/site.webmanifest",
        json.dumps({"start_url": "/app", "scope": "/",
                    "shortcuts": [{"url": "https://api.example.test/new-order"}],
                    "icons": [{"src": "/icons/icon.png"}]}),
    )
    _patch(monkeypatch, page, manifest=manifest)

    result = endpoints.extract("www.example.test")

    values = [entry["value"] for entry in result["endpoints"]]
    assert "https://api.example.test/new-order" in values
    assert "/app" in values
    row = _coverage(result, "manifest")
    assert row["state"] == states.ANSWERED
    assert row["bytes"] == len(manifest.body)


def test_every_source_has_a_coverage_row_with_bytes_and_a_state(monkeypatch):
    page = _answer("https://www.example.test/", "<html><body>nothing here</body></html>")
    _patch(monkeypatch, page)

    result = endpoints.extract("www.example.test")

    recorded = {row["source"] for row in result["coverage"]}
    assert recorded == {name for name, _label in endpoints.SOURCE_ROWS}
    for row in result["coverage"]:
        assert isinstance(row["bytes"], int) and row["bytes"] >= 0
        assert row["state"] in states.STATES
        assert row["label"]
    assert result["coverage_complete"] is True


def test_nothing_found_while_a_source_went_unread_is_cannot_determine(monkeypatch):
    """The bundles are the only source that could name a host, and they refused.

    Saying "empty" here would be a claim about the site made from a source that
    never answered, which is the defect this rule exists to stop.
    """
    page = _answer(
        "https://www.example.test/",
        '<html><body>nothing named here<script src="/static/app.js"></script></body></html>',
    )
    blocked = _answer("https://www.example.test/static/app.js", "", status=403,
                      state=states.BLOCKED, detail="HTTP 403")
    _patch(monkeypatch, page, bundle=blocked)

    result = endpoints.extract("www.example.test")

    assert result["state"] == endpoints.CANNOT_DETERMINE
    assert result["coverage_complete"] is False
    assert "cannot say" in result["sentence"]
    assert "JavaScript bundles" in result["sentence"]
    row = _coverage(result, "bundles")
    assert row["state"] == states.BLOCKED


def test_nothing_found_with_every_source_read_is_empty_not_cannot_determine(monkeypatch):
    page = _answer("https://www.example.test/", "<html><body>a page with no links</body></html>")
    _patch(monkeypatch, page)

    result = endpoints.extract("www.example.test")

    assert result["state"] == states.EMPTY
    assert result["coverage_complete"] is True
    assert "named no path" in result["sentence"]
