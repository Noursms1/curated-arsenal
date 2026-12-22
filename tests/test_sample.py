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


def _pairs(html):
    """(claim, verdict) from the table and from the cards, read out of the same page."""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "html.parser")
    table_pairs = []
    wrapper = soup.select_one(".verdict-table")
    if wrapper is not None:
        table = wrapper.find("table")
        headers = [cell.get_text(" ", strip=True).lower() for cell in table.find_all("th")]
        for row in table.find_all("tr"):
            cells = row.find_all("td")
            if not cells:
                continue
            record = dict(zip(headers, [cell.get_text(" ", strip=True) for cell in cells]))
            table_pairs.append((record.get("claim", ""), record.get("verdict", "")))
    card_pairs = []
    for card in soup.select(".verdict-card"):
        card_pairs.append((card.select_one(".verdict-claim").get_text(" ", strip=True),
                           card.select_one(".verdict-answer").get_text(" ", strip=True)))
    return table_pairs, card_pairs


def test_the_narrow_cards_carry_the_same_three_answers_as_the_table(client):
    """The phone layout is the same document, not a summary of it.

    Compared pair by pair, in order: the same claim text and the same verdict for each row.
    A card block that dropped a column or a claim, or reordered them, fails here.
    """
    html = client.get("/sample").get_data(as_text=True)
    table_pairs, card_pairs = _pairs(html)
    assert len(table_pairs) == 3, table_pairs
    assert card_pairs == table_pairs


def test_the_narrow_cards_show_the_weakest_link_too(client):
    html = client.get("/sample").get_data(as_text=True)
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "html.parser")
    links = [card.select_one(".verdict-link").get_text(" ", strip=True)
             for card in soup.select(".verdict-card")]
    assert len(links) == 3
    assert all("weakest link:" in text for text in links)
    assert any("observed_in_local_run" in text for text in links)


def test_one_rendering_is_hidden_at_a_time():
    """The cards show below the breakpoint and the table above it, and never both."""
    css = open(os.path.join(ROOT, "static", "css", "style.css"), encoding="utf-8").read()
    narrow = css.split("@media (max-width: 700px)", 1)[1]
    assert ".verdict-cards { display: grid" in narrow
    assert ".sample-pack .verdict-table { display: none" in narrow
    assert ".verdict-cards { display: none" in css.split("@media (max-width: 700px)", 1)[0]
