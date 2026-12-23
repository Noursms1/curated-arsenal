# -*- coding: utf-8 -*-
"""Which observation can evidence which class, and when it needs a control.

The defect this exists against happened in this repository: an HTML door page was
recorded as `exposed_file`, matched on `<!DOCTYPE html>`, and the loop stamped the
verdict `supported`. Nothing about the exchange was false - the page did answer
with HTML - and the verdict was still a false positive, because the observation
could not tell an exposed file from any page on the internet.

So the class is not a label on the observation; it constrains it. Two rules:

* **A class accepts only the matcher kinds that can evidence it.** An open
  redirect is a `Location` header or a redirect status, never a marker in a body;
  a missing security header is a header that is absent. A matcher outside the
  class's list is refused when the reproduction is built, before anything runs.
* **A class that cannot tell its positive from an unrelated page needs a
  control.** A 200 with HTML is every page; an exposed file is a 200 whose body
  differs from the same path with a value that must not exist. Where the class
  needs a comparison, one observation supports nothing and the verdict stays
  `cannot_determine` with `control_absent`.

A class with no rule here cannot support anything: the honest answer for a class
nobody has written the rule for is that we do not know what would evidence it.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

SCHEMA = "arsenal-evidence-rules/1"

# Matcher kinds the loop can produce (engine.observation.loop.MATCHERS) plus the
# one a header's absence needs.
ACCEPTS = ("body_contains", "header_contains", "status_is", "header_absent")

RULES: Dict[str, Dict[str, Any]] = {
    "open_redirect": {
        "accepts": ("header_contains", "status_is"),
        "needs_control": True,
        "why": "a redirect is the Location header or the redirect status; a marker in a "
               "body is a reflection, and the control is the same parameter with a "
               "value that must not redirect",
    },
    "exposed_file": {
        "accepts": ("body_contains",),
        "needs_control": True,
        "why": "a 200 with a body is every page; the control is the same path with a "
               "value that must not exist, and the finding is the difference",
    },
    "cors_misconfiguration": {
        "accepts": ("header_contains",),
        "needs_control": False,
        "why": "the Access-Control-Allow-Origin header and its credentials flag are "
               "present or absent in one response, and the header is the whole claim",
    },
    "missing_security_header": {
        "accepts": ("header_absent",),
        "needs_control": False,
        "why": "the header is absent from the response, which one response settles",
    },
    "hardcoded_secret": {
        "accepts": ("body_contains",),
        "needs_control": False,
        "why": "the claim is that this shaped string is in the response, and one "
               "response answers that",
    },
    "subdomain_takeover": {
        "accepts": ("body_contains", "header_contains"),
        "needs_control": True,
        "why": "the fingerprint alone is a page; the control is the CNAME's own "
               "resolution state beside the page that answered",
    },
    "authorization_two_account": {
        "accepts": ("status_is", "body_contains"),
        "needs_control": True,
        "why": "the same request as two accounts is the comparison; one account alone "
               "cannot show a missing check",
    },
    "source_authorization_gap": {
        "accepts": ("body_contains",),
        "needs_control": False,
        "why": "a static read of the source names the guard and where it is missing",
    },
    "policy_rule_gap": {
        "accepts": ("body_contains",),
        "needs_control": False,
        "why": "a static read of the policy names the rule and what it enables",
    },
    "android_exposed_component": {
        "accepts": ("body_contains",),
        "needs_control": False,
        "why": "the manifest states whether the component is exported",
    },
    "android_insecure_build": {
        "accepts": ("body_contains",),
        "needs_control": False,
        "why": "the build's own flags are the claim",
    },
    "android_dangerous_permission": {
        "accepts": ("body_contains",),
        "needs_control": False,
        "why": "the manifest's permission list is the claim",
    },
}


def rule(class_id: Optional[str]) -> Optional[Dict[str, Any]]:
    return RULES.get(class_id or "")


def accepts(class_id: Optional[str], kind: Optional[str]) -> bool:
    entry = rule(class_id)
    return bool(entry) and kind in entry["accepts"]


def needs_control(class_id: Optional[str]) -> bool:
    entry = rule(class_id)
    return True if entry is None else bool(entry["needs_control"])


def why(class_id: Optional[str]) -> str:
    entry = rule(class_id)
    if entry is None:
        return "no rule says what would evidence this class"
    return entry["why"]


def check(class_id: Optional[str], kind: Optional[str]) -> Dict[str, Any]:
    """Whether this matcher can evidence this class, and the sentence either way."""
    entry = rule(class_id)
    if entry is None:
        return {"ok": False, "reason": "class_rule_missing",
                "sentence": "%s: %s" % (class_id, why(class_id))}
    if kind not in entry["accepts"]:
        return {"ok": False, "reason": "observation_not_of_this_class",
                "sentence": ("a %s matcher cannot evidence %s: %s"
                             % (kind, class_id, entry["why"]))}
    return {"ok": True, "reason": None, "sentence": entry["why"]}
