"""The playbook is loaded before hunt work, or it is a document nobody reads."""

import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLAYBOOK = os.path.join(ROOT, "docs", "HUNTING.md")

SECTIONS = [
    "The standing rules", "Permission", "Rate", "Trace states", "Stages",
    "Tools and their declared limits", "Reporting", "Failure modes actually hit",
]


def test_the_playbook_exists_and_is_short_enough_to_be_read():
    text = open(PLAYBOOK, encoding="utf-8").read()
    words = len(re.findall(r"\S+", text))
    assert words < 1100, "the playbook is %d words; one longer than the work does not get read" % words


def test_it_carries_every_section_a_hunter_needs_in_order():
    text = open(PLAYBOOK, encoding="utf-8").read()
    positions = []
    for section in SECTIONS:
        match = re.search(r"^## \d+\. %s" % re.escape(section), text, re.M)
        assert match, "missing section: %s" % section
        positions.append(match.start())
    assert positions == sorted(positions), "the sections are out of the order a hunter needs them"


def test_the_rate_section_carries_the_numbers_that_produced_it():
    text = open(PLAYBOOK, encoding="utf-8").read()
    assert "estate-wide" in text.lower()
    assert "73 requests" in text and "75 hosts" in text
    assert "temporary block" in text


def test_the_method_document_points_at_it_before_anything_else():
    method = open(os.path.join(ROOT, "docs", "METHOD.md"), encoding="utf-8").read()
    assert "docs/HUNTING.md" in method[:400], "METHOD.md does not send a reader to the playbook first"


def test_every_tool_it_names_is_in_the_registry():
    text = open(PLAYBOOK, encoding="utf-8").read()
    named = set(re.findall(r"`(surface_map|passive_enum|binding_map)`", text))
    assert named, "the playbook names no tool"
    registered = {t["id"] for t in json.load(open(os.path.join(ROOT, "data", "tools.json")))["tools"]}
    assert named <= registered, named - registered
