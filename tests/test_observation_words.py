# -*- coding: utf-8 -*-
"""The word ban applies to the app's own words, not to a verbatim quote."""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import words  # noqa: E402


def test_the_app_may_not_call_a_target_safe_or_secure():
    problems = words.check([words.generated("The target is safe and its login is secure.")])
    assert [problem["word"] for problem in problems] == ["safe", "secure"]


def test_a_verbatim_policy_quote_keeps_its_own_words():
    segments = [words.quote("Our login flow is secure.", program="coinbase",
                            section="Testing rules")]
    assert words.check(segments) == []


def test_an_unattributed_quote_is_the_app_talking():
    assert words.check([{"kind": "quote", "text": "this is secure"}])[0]["problem"] == \
        "unattributed_quote"


def test_a_longer_word_is_not_the_banned_word():
    assert words.check([words.generated("the flow is securely configured")]) == []


def test_a_real_program_card_passes_its_own_ban():
    profiles = json.load(open(os.path.join(ROOT, "config", "program_profiles.json")))
    for handle in ("coinbase", "wolt", "robinhood"):
        segments = words.card(profiles["programs"][handle])
        assert segments, handle
        assert words.check(segments) == [], handle


def test_the_generated_part_of_a_card_is_still_checked():
    segments = words.card(json.load(open(os.path.join(ROOT, "config", "program_profiles.json")))
                          ["programs"]["wolt"]) + [words.generated("so this target is safe")]
    assert words.check(segments)[0]["word"] == "safe"
