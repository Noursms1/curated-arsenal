# -*- coding: utf-8 -*-
"""What a price may attach to: a tool's verdict, and only a verified one."""
from __future__ import annotations

import pytest

from engine import billing


def _verdict(word, reason="x"):
    block = {"verdict": word, "reason": reason, "sentence": "a sentence",
             "billable": word in ("found", "no_finding_in_checked_scope")}
    if word == "no_finding_in_checked_scope":
        # The middle verdict cannot be stated without the scope it is about.
        block["limits"] = {"surface": "in-scope.test",
                           "check_class": "network traffic",
                           "at": "2026-12-22T10:00:00Z"}
    return block


# ---------------------------------------------------------------- one line
def test_a_found_result_can_carry_a_price():
    line = billing.line("crtsh", _verdict("found"), price=1500, currency="USD")
    assert line["billable"] is True
    assert line["priced"] is True
    assert line["price"] == 1500
    assert line["currency"] == "USD"
    assert line["price_unit"] == "minor"
    assert line["price_refused"] is None


def test_a_clean_checked_result_can_carry_a_price_because_the_work_was_done():
    line = billing.line("crtsh", _verdict("no_finding_in_checked_scope"), price=1500, currency="USD")
    assert line["billable"] is True and line["priced"] is True


def test_a_not_checked_result_refuses_the_price_rather_than_billing_silence():
    line = billing.line("crtsh", _verdict("not-checked"), price=1500, currency="USD")
    assert line["billable"] is False
    assert line["priced"] is False
    assert line["price"] is None
    assert line["price_refused"] == "not_billable"


def test_the_loud_form_of_the_gate_raises_and_names_the_verdict():
    line = billing.line("crtsh", _verdict("not-checked"))
    with pytest.raises(billing.NotBillable) as denied:
        billing.attach_price(line, 1500, "USD")
    assert "not-checked" in str(denied.value)


def test_attaching_a_price_to_a_verified_line_works():
    line = billing.line("crtsh", _verdict("found"))
    priced = billing.attach_price(line, 900, "EUR")
    assert priced["price"] == 900 and priced["currency"] == "EUR"
    # The original line is untouched: a price is a new fact, not a mutation.
    assert line["priced"] is False


def test_a_price_cannot_attach_to_an_unscoped_nothing_found():
    """The gate composes with the verdict's own: a scope-less claim is no claim."""
    from engine.verdict import UnscopedVerdict

    with pytest.raises(UnscopedVerdict):
        billing.line("nuclei", {"verdict": "no_finding_in_checked_scope"})


def test_a_verdict_this_build_cannot_read_is_refused():
    from engine.verdict import VerdictMissing

    with pytest.raises(VerdictMissing):
        billing.line("crtsh", {"verdict": "probably-fine"})


@pytest.mark.parametrize("bad", [True, 1.5, -100, "fifteen"])
def test_a_price_that_is_not_a_whole_non_negative_amount_is_refused(bad):
    with pytest.raises(billing.BillingError):
        billing.line("crtsh", _verdict("found"), price=bad, currency="USD")


def test_a_price_without_a_currency_is_refused():
    with pytest.raises(billing.BillingError) as denied:
        billing.line("crtsh", _verdict("found"), price=1500)
    assert "needs a currency" in str(denied.value)


# ---------------------------------------------------------------- the order
def test_an_order_counts_billable_and_not_checked_separately():
    lines = [
        billing.line("crtsh", _verdict("found")),
        billing.line("nuclei", _verdict("no_finding_in_checked_scope")),
        billing.line("nmap", _verdict("not-checked")),
    ]
    order = billing.order(lines, target="in-scope.test")
    assert order["counts"] == {"found": 1, "no_finding_in_checked_scope": 1, "not-checked": 1}
    assert order["billable"] == 2
    assert order["not_billable"] == 1
    assert order["target"] == "in-scope.test"


def test_an_order_with_unpriced_billable_lines_has_no_total():
    lines = [
        billing.line("crtsh", _verdict("found"), price=1500, currency="USD"),
        billing.line("nuclei", _verdict("no_finding_in_checked_scope")),
    ]
    order = billing.order(lines)
    assert order["priced"] is False
    assert order["total"] is None
    assert "no price" in order["sentence"]


def test_an_order_with_every_billable_line_priced_has_a_total():
    lines = [
        billing.line("crtsh", _verdict("found"), price=1500, currency="USD"),
        billing.line("nuclei", _verdict("no_finding_in_checked_scope"), price=500, currency="USD"),
        billing.line("nmap", _verdict("not-checked"), price=500, currency="USD"),
    ]
    order = billing.order(lines)
    assert order["priced"] is True
    assert order["total"] == 2000
    assert order["currency"] == "USD"


def test_an_order_that_verified_nothing_is_not_priced_at_all():
    order = billing.order([billing.line("nmap", _verdict("not-checked"))])
    assert order["total"] is None
    assert order["billable"] == 0
    assert "nothing to price" in order["sentence"]


def test_one_order_cannot_hold_two_currencies():
    lines = [
        billing.line("crtsh", _verdict("found"), price=1500, currency="USD"),
        billing.line("nuclei", _verdict("found"), price=1500, currency="EUR"),
    ]
    with pytest.raises(billing.BillingError) as denied:
        billing.order(lines)
    assert "two currencies" in str(denied.value)
