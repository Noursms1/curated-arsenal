# -*- coding: utf-8 -*-
"""What the subscription sells, what stays free, and where the line is read from.

The promises a reader of the money model relies on, each one tested here:

  * the refusal page is outside the paid layer, for every plan and for no plan
    at all, so no later change can quietly move it behind a subscription;
  * a capability in the paid layer is granted only on a plan whose record says
    it is a subscription - never because the plan's name sounds paid;
  * a plan id on its own is not an answer, and neither is an unknown capability:
    both are refused rather than granted by default.
"""
from __future__ import annotations

import json
import os

import pytest

from engine import entitlement
from engine.plans import PlanCatalogue

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FREE_PLAN = {"id": "free", "label": "Free", "subscription": False}
PRO_PLAN = {"id": "pro", "label": "Pro", "subscription": True}


# ------------------------------------------------------------- the catalogue
def test_every_capability_has_a_side_and_a_sentence():
    for item in entitlement.catalogue():
        assert item["side"] in entitlement.SIDES, item
        assert item["sentence"].strip(), item
        assert item["id"] == item["id"].strip().lower(), item


def test_capability_ids_are_unique():
    ids = entitlement.ids()
    assert len(ids) == len(set(ids)), ids


def test_both_sides_of_the_line_are_populated():
    """A line with nothing on one side of it is not a line."""
    assert entitlement.ids(entitlement.SOLD), "nothing is sold"
    assert entitlement.ids(entitlement.FREE), "nothing is free"


def test_an_unknown_capability_is_refused_rather_than_granted():
    answer = entitlement.granted("everything", PRO_PLAN)
    assert answer["granted"] is False
    assert answer["reason"] == "capability_unknown"


# ----------------------------------------------------------- the refusal page
def test_the_refusals_page_is_outside_the_paid_layer():
    """The page says it is free; the model has to agree, or one of them is wrong."""
    assert entitlement.capability("refusals_page")["side"] == entitlement.FREE


@pytest.mark.parametrize("plan", [None, FREE_PLAN, PRO_PLAN, {"id": "pro"}, "pro"])
def test_the_refusals_page_is_granted_whatever_the_plan(plan):
    answer = entitlement.granted("refusals_page", plan)
    assert answer["granted"] is True, answer
    assert answer["reason"] == "outside_the_paid_layer"


def test_asking_for_access_is_free_too():
    assert entitlement.granted("access_request", None)["granted"] is True


# ------------------------------------------------------------- the paid layer
@pytest.mark.parametrize("name", ["policy_card", "scope_gate", "run_record",
                                  "settlement_record"])
def test_the_policy_and_authorisation_service_is_what_is_sold(name):
    assert entitlement.capability(name)["side"] == entitlement.SOLD


def test_a_sold_capability_is_refused_on_a_plan_that_is_not_a_subscription():
    answer = entitlement.granted("policy_card", FREE_PLAN)
    assert answer["granted"] is False
    assert answer["reason"] == "no_subscription"
    assert "subscription" in answer["sentence"]


def test_a_sold_capability_is_granted_on_a_subscription():
    answer = entitlement.granted("policy_card", PRO_PLAN)
    assert answer["granted"] is True
    assert answer["reason"] == "subscription"


def test_a_plan_id_alone_is_not_an_answer():
    """`pro` sounds paid. Sounding paid is not a plan record."""
    answer = entitlement.granted("policy_card", "pro")
    assert answer["granted"] is False
    assert answer["reason"] == "plan_unknown"


def test_a_plan_record_without_the_flag_is_not_a_subscription():
    answer = entitlement.granted("policy_card", {"id": "pro", "label": "Pro"})
    assert answer["granted"] is False
    assert answer["reason"] == "plan_unknown"


def test_a_flag_that_is_not_a_boolean_is_not_read_as_one():
    answer = entitlement.granted("policy_card", {"id": "pro", "subscription": "yes"})
    assert answer["granted"] is False
    assert answer["reason"] == "plan_unknown"


# ------------------------------------------------------------------- status
def test_status_names_what_is_refused_as_well_as_what_is_granted():
    status = entitlement.status(FREE_PLAN)
    assert "refusals_page" in status["covered"]
    assert "policy_card" in status["refused"]
    assert status["subscription"] is False
    assert len(status["answers"]) == len(entitlement.catalogue())


def test_status_for_a_subscription_covers_the_paid_layer_and_still_names_the_page():
    status = entitlement.status(PRO_PLAN)
    assert status["subscription"] is True
    assert "policy_card" in status["covered"]
    assert "refusals_page" in status["covered"]
    assert "outside it" in status["sentence"]


def test_status_without_a_plan_record_grants_nothing_paid_and_says_so():
    status = entitlement.status(None)
    assert status["subscription"] is None
    assert status["covered"] == entitlement.ids(entitlement.FREE)
    assert "No plan record" in status["sentence"]


# ------------------------------------------------------- the plan catalogue
def test_the_shipped_plans_say_which_one_is_a_subscription():
    catalogue = PlanCatalogue(base_dir=ROOT)
    assert catalogue.is_subscription("free") is False
    assert catalogue.is_subscription("pro") is True
    assert catalogue.is_subscription("team") is True
    assert catalogue.is_subscription("platinum") is False


def test_the_shipped_free_plan_does_not_get_the_paid_layer():
    """The file and the model have to agree about what the default plan is."""
    catalogue = PlanCatalogue(base_dir=ROOT)
    answer = entitlement.granted("policy_card", catalogue.record_for("free"))
    assert answer["granted"] is False


def test_a_plan_added_without_the_flag_is_not_silently_sold(tmp_path):
    path = tmp_path / "plans.json"
    path.write_text(json.dumps({
        "version": 1,
        "default": "free",
        "plans": [
            {"id": "free", "label": "Free", "rate_limit_per_minute": None},
            {"id": "studio", "label": "Studio", "rate_limit_per_minute": 300},
        ],
    }), encoding="utf-8")
    catalogue = PlanCatalogue(str(path))
    assert catalogue.is_subscription("studio") is False
    assert entitlement.granted("policy_card", catalogue.record_for("studio"))["granted"] is False


def test_a_subscription_flag_that_is_not_a_boolean_is_a_broken_file(tmp_path):
    path = tmp_path / "plans.json"
    path.write_text(json.dumps({
        "version": 1,
        "default": "free",
        "plans": [{"id": "free", "label": "Free", "subscription": "yes"}],
    }), encoding="utf-8")
    catalogue = PlanCatalogue(str(path))
    assert catalogue.load_error, "a flag this build cannot read has to be an error"
    assert catalogue.is_subscription("free") is False
