import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import class_library as cl


def test_every_class_carries_a_published_taxonomy_and_says_it_is_unverified():
    for entry in cl.CLASSES:
        assert entry["taxonomy"], entry["id"]
        assert set(entry["taxonomy"]) & set(cl.TAXONOMY_SOURCES)
        assert entry["mapping_verified"] is False


def test_a_class_without_demonstrated_exploitation_is_a_lead_not_a_finding():
    entry = cl.by_id("cors_misconfiguration")
    out = cl.completeness(entry)
    assert out["have"]["exploitation"] is False
    assert out["state"] == "lead"
    assert "lead, not a finding" in out["reason"]


def test_a_class_with_all_six_is_a_finding():
    entry = dict(cl.by_id("open_redirect"))
    entry["exploitation"] = "the second origin reads the token in the fragment"
    out = cl.completeness(entry)
    assert out["state"] == "finding"
    assert out["missing"] == []


def test_missing_remediation_is_named():
    entry = dict(cl.by_id("open_redirect"))
    entry["exploitation"] = "shown"
    entry["remediation"] = ""
    out = cl.completeness(entry)
    assert out["state"] == "incomplete" and out["missing"] == ["remediation"]


def test_the_view_lists_every_class_with_what_it_lacks():
    view = cl.library_view()
    assert len(view) == len(cl.CLASSES)
    assert all(item["state"] in ("lead", "incomplete", "finding") for item in view)
    assert all(item["detection"] for item in view)
