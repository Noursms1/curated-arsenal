# -*- coding: utf-8 -*-
"""The sample page renders the pack that is on this branch, every time it is asked for.

The rules these tests hold: no committed HTML (a snapshot keeps the old words after the pack
changes), the three verdicts before the definitions, the page naming the case and the time it
was produced, and a visible "unavailable" state rather than an empty page or a 500 when the
pack cannot be read or does not name itself.
"""
from __future__ import annotations

import os

import pytest

from engine import sample_pack

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

GOOD_PACK = """# Proof pack: Example 1.0, one claim

Case `pp-example-1-0`, produced by Curated Arsenal from the files the customer sent.

## What the words mean

Three verdicts, about the evidence.

| verdict | what it rests on |
| --- | --- |
| `supported` | every critical link is Arsenal's own |

## The verdicts

| # | claim | verdict |
| --- | --- | --- |
| 1 | the share activity answers | **supported** |

Produced 2026-12-22T11:05:47Z.
"""


@pytest.fixture
def pack_file(tmp_path, monkeypatch):
    path = tmp_path / "pack.md"
    path.write_text(GOOD_PACK, encoding="utf-8")
    monkeypatch.setenv(sample_pack.PACK_ENV, str(path))
    return path


def test_the_page_names_the_case_and_when_the_pack_was_produced(client, pack_file):
    page = client.get("/sample").get_data(as_text=True)
    assert "pp-example-1-0" in page
    assert "2026-12-22T11:05:47Z" in page
    assert str(pack_file) in page or pack_file.name in page


def test_the_verdicts_come_before_the_definitions(client, pack_file):
    page = client.get("/sample").get_data(as_text=True)
    assert page.index("<h2>The verdicts</h2>") < page.index("<h2>What the words mean</h2>")


def test_the_pack_is_read_on_every_request(client, pack_file):
    assert "the share activity answers" in client.get("/sample").get_data(as_text=True)
    pack_file.write_text(GOOD_PACK.replace("the share activity answers", "a rewritten claim"),
                         encoding="utf-8")
    page = client.get("/sample").get_data(as_text=True)
    assert "a rewritten claim" in page
    assert "the share activity answers" not in page


def test_a_missing_pack_renders_the_unavailable_state(client, tmp_path, monkeypatch):
    monkeypatch.setenv(sample_pack.PACK_ENV, str(tmp_path / "not-there.md"))
    response = client.get("/sample")
    assert response.status_code == 503
    page = response.get_data(as_text=True)
    assert "The sample is unavailable" in page
    assert "not-there.md" in page


def test_a_pack_that_does_not_name_itself_is_refused(client, tmp_path, monkeypatch):
    path = tmp_path / "pack.md"
    path.write_text("# Something\n\nNo case, no production time.\n", encoding="utf-8")
    monkeypatch.setenv(sample_pack.PACK_ENV, str(path))
    response = client.get("/sample")
    assert response.status_code == 503
    page = response.get_data(as_text=True)
    assert "The sample is unavailable" in page
    assert "case" in page and "production time" in page


def test_the_committed_pack_renders_and_is_the_one_in_the_tree(client):
    """The real pack file, as this branch carries it."""
    page = client.get("/sample")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "pp-northwind-tickets-4-2-1" in text
    assert "cannot_determine" in text
    assert text.index("<h2>The verdicts</h2>") < text.index("<h2>What the words mean</h2>")


def test_no_rendered_pack_is_committed_as_a_template():
    template = open(os.path.join(ROOT, "templates", "sample.html"), encoding="utf-8").read()
    assert "pack.html" in template, "the template must render the pack it is given"
    assert "pp-northwind" not in template, "a committed pack body would drift from the file"
