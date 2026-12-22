# -*- coding: utf-8 -*-
"""What may be priced, and the line a price may attach to.

The rule this module exists to enforce: a price attaches to a tool's verdict,
never to a run that happened, and never to a result nobody verified. A run that
examined nothing is not a cheap result, it is not a result, and the three zeros
are not interchangeable:

    found           a finding that carries what produced it. Priced.
    no_finding_in_checked_scope
                    the run counted what it examined, found nothing, and
                    recorded the surface, the class of check and the time.
                    Priced: the work was done, and "nothing here" is an
                    answer about that scope.
    not-checked     no path, an unread file, a hidden error. Never priced, and
                    a caller that tries to attach a price is refused rather than
                    quietly served a zero.

The verdict itself is `engine.verdict`'s, not a second opinion: this module reads
it and decides only what a price may sit on. Money is an integer count of the
currency's minor unit, because a float price is a rounding error waiting for a
customer to notice, and a price with no currency is a number with no meaning.
What a tool costs is not decided here. The caller supplies the price or there is
no price; a line with no price says so rather than defaulting to zero, and an
order with unpriced billable lines has no total rather than a total that is
missing its most expensive part.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from engine import verdict as verdict_model

# The unit a price is counted in. Named on every line that carries one, because
# "1500" is 15.00 or 1500.00 depending on a currency nobody wrote down.
MINOR_UNITS = "minor"


class BillingError(ValueError):
    """A line or an order this build cannot build, with the reason it names."""


class NotBillable(BillingError):
    """A price was attached to a verdict that is not a verified result."""


def _price(value: Any) -> Optional[int]:
    """A price in minor units, or None. A bool is not an amount."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise BillingError("a price must be a number of minor units, not a boolean")
    if isinstance(value, int):
        amount = value
    elif isinstance(value, float):
        if value != int(value):
            raise BillingError(
                "a price must be a whole number of minor units; %r has a fractional "
                "part, and a float price is a rounding error waiting to happen" % value)
        amount = int(value)
    elif isinstance(value, str) and value.strip().isdigit():
        amount = int(value.strip())
    else:
        raise BillingError("a price must be a whole number of minor units, not %r" % (value,))
    if amount < 0:
        raise BillingError("a price cannot be negative")
    return amount


def line(tool_id: Any, verdict: Any, *, price: Any = None,
         currency: Optional[str] = None) -> Dict[str, Any]:
    """One tool's result, and the price it may carry.

    A price offered for a verdict that is not a verified result is not attached:
    the line comes back billable false, priced false, with `price_refused`
    naming why. That is a refusal a caller can read, not a silent zero, and it
    is the gate: nothing billable attaches to a result nobody verified.
    """
    word = verdict_model.require(verdict)
    block = verdict if isinstance(verdict, dict) else {"verdict": word}
    billable = word in verdict_model.BILLABLE
    amount = _price(price)
    refused = None
    if amount is not None and not billable:
        refused = "not_billable"
        amount = None
    if amount is not None and not str(currency or "").strip():
        raise BillingError(
            "a price needs a currency: an amount with no unit is a number a customer "
            "cannot check")
    return {
        "tool_id": str(tool_id) if tool_id else None,
        "verdict": word,
        "reason": block.get("reason"),
        "sentence": block.get("sentence"),
        "billable": billable,
        "price": amount,
        "currency": str(currency).strip() if amount is not None else None,
        "price_unit": MINOR_UNITS if amount is not None else None,
        "priced": amount is not None,
        "price_refused": refused,
    }


def attach_price(entry: Dict[str, Any], price: Any, currency: Optional[str]) -> Dict[str, Any]:
    """Attach a price to a line, or refuse by name.

    The loud form of the same gate. A caller that has a price and a not-checked
    result is told so, because the alternative is a customer billed for silence.
    """
    if not isinstance(entry, dict):
        raise BillingError("a price attaches to a line, not to %r" % (entry,))
    if not entry.get("billable"):
        raise NotBillable(
            "refused: the verdict is %s, and only a verified result can carry a price"
            % entry.get("verdict"))
    amount = _price(price)
    if amount is None:
        raise BillingError("no price was given")
    if not str(currency or "").strip():
        raise BillingError(
            "a price needs a currency: an amount with no unit is a number a customer "
            "cannot check")
    updated = dict(entry)
    updated.update({"price": amount, "currency": str(currency).strip(),
                    "price_unit": MINOR_UNITS, "priced": True, "price_refused": None})
    return updated


def order(lines: Iterable[Dict[str, Any]], *, target: Any = None,
          currency: Optional[str] = None) -> Dict[str, Any]:
    """The lines of one order, counted, with a total only when every line is priced.

    An order is one request that ran several tools. Each line stands on its own
    tool's verdict, and the counts never add a billable run to a not-checked one:
    an order of five runs where three examined something is three billable runs
    and two that are not, and it says both numbers.
    """
    rows = [row for row in lines or [] if isinstance(row, dict)]
    tally = verdict_model.tally([row.get("verdict") for row in rows])
    billable = [row for row in rows if row.get("billable")]
    priced = [row for row in billable if row.get("priced")]
    units = {row.get("currency") for row in priced if row.get("currency")}
    if len(units) > 1:
        raise BillingError(
            "one order cannot hold two currencies: %s" % ", ".join(sorted(units)))
    currency_name = (sorted(units)[0] if units
                     else (str(currency).strip() if currency else None))
    total: Optional[int] = None
    if priced and len(priced) == len(billable):
        total = sum(int(row["price"]) for row in priced)
    if total is not None:
        sentence = ("%s %s is billable: %d line%s priced."
                    % (total, currency_name or "", len(priced),
                       "" if len(priced) == 1 else "s"))
    elif billable:
        sentence = ("No total: %d of %d billable line%s carr%s no price, and a total "
                    "that leaves out the part nobody priced is a wrong number rather "
                    "than an incomplete one."
                    % (len(billable) - len(priced), len(billable),
                       "" if len(billable) == 1 else "s",
                       "ies" if len(billable) == 1 else "y"))
    else:
        sentence = ("No total: no line in this order is a verified result, so there is "
                    "nothing to price.")
    return {
        "target": str(target) if target else None,
        "lines": rows,
        "counts": tally["counts"],
        "billable": tally["billable"],
        "not_billable": tally["not_billable"],
        "total": total,
        "currency": currency_name,
        "price_unit": MINOR_UNITS,
        "priced": total is not None,
        "sentence": sentence,
        "verdict_sentence": tally["sentence"],
    }
