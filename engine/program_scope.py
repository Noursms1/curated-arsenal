# -*- coding: utf-8 -*-
"""Asset-scope rules a policy states that a host pattern cannot express.

`engine.scope` and `engine.hostmatch` answer one question: does this host match
an entry the program published. Some programs publish more than entries. Amazon's
VRP policy lists the marketplaces it pays for and then names, in prose, the
shapes it never wants tested - a non-production environment, anything with `aws`
in the subdomain, anything ending `.dev` or `.a2z`, anything that redirects to
its identity provider or to AWS, and anything inside the AWS IP space. A
wildcard entry cannot carry those, so a run that only matched entries would ask
every one of them for a root page and call it in scope.

So this module is the second half of the answer, and it is deliberately narrow:

* it decides one host, one address or one redirect target at a time;
* every refusal carries the policy's own sentence and the section it came from,
  because the person reading the run has to be able to check it against the
  policy rather than trust a label;
* a rule that cannot be evaluated is not a pass. The AWS IP space check needs
  the ranges; without them the run refuses instead of asking a host it cannot
  prove is Amazon's.

It does not decide whether the program pays, whether a class is in scope, or
whether automated testing is allowed. Those are other readings, kept elsewhere.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SECTION = "Out-of-Scope Assets"

# The sentences, verbatim from data/policies/amazonvrp.md. A refusal is quoted
# back with the line it came from so a reader can argue with the policy rather
# than with this module.
SENTENCE_NON_PRODUCTION = (
    "Anything that is non-production asset (e.g. - test, qa, integ, preprod, gamma, "
    "beta, user-aliases, regions)"
)
SENTENCE_AWS_SUBDOMAIN = "Anything with aws in the subdomain"
SENTENCE_A2Z = "Anything that is .a2z"
SENTENCE_MIDWAY = "Anything that redirects to [midway-auth.amazon.com](http://midway-auth.amazon.com/)"
SENTENCE_DOT_DEV = "Anything that ends with \\*.dev"
SENTENCE_AWS_REDIRECT = "Anything that redirects to AWS"
SENTENCE_AWS_SPACE = (
    "Security issues discovered in the AWS IP Space "
    "(https://ip-ranges.amazonaws.com/ip-ranges.json) are not in scope for VRP. "
    "AWS customers operate assets in this space."
)

AWS_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"

# The labels the policy names as non-production. Matched as a whole label, or as
# the head or tail of one (`qa-`, `-qa`), never as a substring: `concierge` is
# not `ci` and `devonshire` is not `dev`, which is the mistake a substring check
# makes on the first real host list.
NON_PRODUCTION_LABELS = (
    "test", "qa", "integ", "preprod", "gamma", "beta", "user-aliases", "regions",
)

# Arsenal's own additions, not the policy's words. The policy excludes a class -
# non-production assets - and gives its examples with `e.g.`, which is an open
# class rather than a closed list. These four are the standard names for that same
# class and the policy simply did not name them; refusing them implements the class
# the policy stated. They are kept apart from the eight above so a reader can see
# which words are the program's and which are this app's, and they are matched the
# same way - whole label, head or tail, never a substring, so `devonshire` is still
# not `dev`. The asymmetry decides it: a host wrongly refused is recoverable, a
# host touched while it was out of scope is not.
CONSERVATIVE_NON_PRODUCTION_LABELS = ("staging", "dev", "sandbox", "uat")

SENTENCE_CONSERVATIVE_NON_PRODUCTION = (
    "Arsenal's own addition, not the policy's words: the policy excludes non-production assets "
    "and gives its examples with e.g., so the class is open; staging, dev, sandbox and uat are "
    "standard names for that class and are refused here rather than tested")

# A redirect target that is AWS's own space, by name. The policy says "anything
# that redirects to AWS"; these are the names AWS serves its own services and
# customer storage under.
AWS_REDIRECT_SUFFIXES = (
    ".amazonaws.com", ".amazonaws.com.cn", ".aws.amazon.com", ".aws",
)

MIDWAY_HOST = "midway-auth.amazon.com"


def _labels(host: str, apex: str) -> List[str]:
    """The labels of a host that are not the apex itself."""
    text = str(host or "").strip().lower().rstrip(".")
    base = str(apex or "").strip().lower().rstrip(".")
    if base and text.endswith("." + base):
        head = text[: -(len(base) + 1)]
    elif base and text == base:
        head = ""
    else:
        parts = text.split(".")
        head = ".".join(parts[:-2]) if len(parts) > 2 else ""
    return [label for label in head.split(".") if label]


def _label_matches(label: str, hint: str) -> bool:
    return label == hint or label.startswith(hint + "-") or label.endswith("-" + hint)


def refusal(rule: str, sentence: str, asset: str, detail: str,
            section: str = SECTION) -> Dict[str, Any]:
    """One refused asset, in the shape the run records it.

    The asset ledger keeps a row per asset with the state it reached; a refusal
    is one of those states, and the sentence is what makes it checkable.
    """
    return {
        "asset": asset,
        "state": "refused",
        "rule": rule,
        "sentence": sentence,
        "section": section,
        "detail": detail,
    }


def classify_host(host: str, apex: str) -> Optional[Dict[str, Any]]:
    """The rule that refuses this host, or None when the policy names none.

    The order is the order of the policy's list, so the first rule that matches
    is the first exclusion a reader meets. `aws` is checked over every label
    under the apex rather than as a whole label: the policy says "anything with
    aws in the subdomain", which is the broader reading, and over-refusing is
    the safe direction.
    """
    labels = _labels(host, apex)
    for label in labels:
        for hint in NON_PRODUCTION_LABELS:
            if _label_matches(label, hint):
                return refusal(
                    "non_production_environment", SENTENCE_NON_PRODUCTION, host,
                    "the label %r names a non-production environment the policy excludes" % label)
    # After the policy's own eight, so a rule the program wrote is always the one
    # quoted when both could apply. Same matching, so `devonshire` is not `dev`.
    for label in labels:
        for hint in CONSERVATIVE_NON_PRODUCTION_LABELS:
            if _label_matches(label, hint):
                return refusal(
                    "non_production_environment_conservative",
                    SENTENCE_CONSERVATIVE_NON_PRODUCTION, host,
                    "the label %r names a non-production environment; the policy excluded the "
                    "class by example and this app refuses the standard names it did not list"
                    % label)
    for label in labels:
        if "aws" in label:
            return refusal(
                "aws_in_subdomain", SENTENCE_AWS_SUBDOMAIN, host,
                "the label %r carries 'aws', and the policy excludes anything with aws in the subdomain"
                % label)
    text = str(host or "").strip().lower().rstrip(".")
    if text.endswith(".dev"):
        return refusal("dot_dev", SENTENCE_DOT_DEV, host,
                       "the host ends with .dev, which the policy excludes")
    if text.endswith(".a2z"):
        return refusal("a2z", SENTENCE_A2Z, host,
                       "the host is under .a2z, which the policy excludes")
    return None


def classify_redirect(location: str) -> Optional[Dict[str, Any]]:
    """The rule that refuses a redirect target, or None.

    This is answered after one root request has been made, because a redirect is
    only visible in a response. It is never followed: the run records the target
    and stops at it, which is the difference between reading where a host points
    and testing where it points to.
    """
    from urllib.parse import urlsplit

    text = str(location or "").strip()
    if not text:
        return None
    try:
        target = (urlsplit(text).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not target:
        return None
    if target == MIDWAY_HOST or target.endswith("." + MIDWAY_HOST):
        return refusal("midway_auth_redirect", SENTENCE_MIDWAY, target,
                       "the root redirects to the program's identity provider, so nothing behind it is in scope")
    for suffix in AWS_REDIRECT_SUFFIXES:
        if target == suffix.lstrip(".") or target.endswith(suffix):
            return refusal("aws_redirect", SENTENCE_AWS_REDIRECT, target,
                           "the root redirects to AWS, which the policy excludes")
    return None


def parse_aws_prefixes(document: Any) -> List[str]:
    """Every IPv4 and IPv6 prefix in an ip-ranges.json document."""
    prefixes: List[str] = []
    for item in (document or {}).get("prefixes") or []:
        value = str((item or {}).get("ip_prefix") or "").strip()
        if value:
            prefixes.append(value)
    for item in (document or {}).get("ipv6_prefixes") or []:
        value = str((item or {}).get("ipv6_prefix") or "").strip()
        if value:
            prefixes.append(value)
    return prefixes


def load_aws_prefixes(fetch: Any = None, timeout: float = 20) -> Tuple[List[str], Optional[str]]:
    """The AWS ranges, and why they could not be read when they could not.

    Fetched once per run, from the URL the policy names. A failure is reported
    as a failure: the caller refuses the run rather than treating an unread list
    as an empty one, because an empty list would say every address is Amazon's
    or none is, and both are wrong.
    """
    import json

    from engine.sources import http

    call = fetch or http.fetch
    try:
        answer = call(AWS_RANGES_URL, timeout=timeout, expect="json", retries=0)
    except Exception as exc:  # noqa: BLE001 - any transport failure is "could not ask"
        return [], "%s: %s" % (type(exc).__name__, str(exc)[:140])
    if not getattr(answer, "ok", False):
        return [], "the ranges could not be read (%s)" % (getattr(answer, "detail", "") or "no answer")
    try:
        document = json.loads(answer.body)
    except ValueError as exc:
        return [], "the ranges were not JSON (%s)" % exc
    prefixes = parse_aws_prefixes(document)
    if not prefixes:
        return [], "the ranges document carried no prefix"
    return prefixes, None


def in_aws_space(address: str, prefixes: Sequence[str]) -> bool:
    """Whether this address is inside one of the AWS prefixes.

    An address that will not parse is not in the space by this check: the caller
    has already decided that a name with no address gets no request, and an
    address this cannot read is one the run cannot prove either way.
    """
    try:
        wanted = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return False
    for prefix in prefixes:
        try:
            network = ipaddress.ip_network(str(prefix).strip(), strict=False)
        except ValueError:
            continue
        if wanted.version == network.version and wanted in network:
            return True
    return False


def classify_address(host: str, addresses: Iterable[str],
                     prefixes: Optional[Sequence[str]]) -> Optional[Dict[str, Any]]:
    """The rule that refuses a host by the space its addresses are in.

    `prefixes` of None is "the ranges were not read", which is a refusal of its
    own: a host this run cannot check against the AWS space is a host the policy
    may exclude, and asking it anyway is the request the policy asks nobody to
    make.
    """
    if prefixes is None:
        return refusal(
            "aws_ip_space_unread", SENTENCE_AWS_SPACE, host,
            "the AWS ranges could not be read, so no host could be checked against the AWS IP space")
    for address in addresses or []:
        if in_aws_space(address, prefixes):
            return refusal(
                "aws_ip_space", SENTENCE_AWS_SPACE, host,
                "the address %s is inside the AWS IP space, which the policy excludes" % address)
    return None


def rules_for(program: Optional[str]) -> Tuple[Dict[str, Any], ...]:
    """The named rules for a program, in the policy's order. Empty for others.

    Empty is the honest answer for a program whose policy nobody has read into
    this module: it is not a statement that the program has no exclusions, and
    the caller that needs one for such a program does not get a silent pass from
    here - it gets no rule, which is what a caller has to notice.
    """
    if str(program or "").strip().lower() != "amazonvrp":
        return ()
    return (
        {"id": "non_production_environment", "sentence": SENTENCE_NON_PRODUCTION, "section": SECTION},
        {"id": "non_production_environment_conservative",
         "sentence": SENTENCE_CONSERVATIVE_NON_PRODUCTION, "section": SECTION},
        {"id": "aws_in_subdomain", "sentence": SENTENCE_AWS_SUBDOMAIN, "section": SECTION},
        {"id": "dot_dev", "sentence": SENTENCE_DOT_DEV, "section": SECTION},
        {"id": "a2z", "sentence": SENTENCE_A2Z, "section": SECTION},
        {"id": "midway_auth_redirect", "sentence": SENTENCE_MIDWAY, "section": SECTION},
        {"id": "aws_redirect", "sentence": SENTENCE_AWS_REDIRECT, "section": SECTION},
        {"id": "aws_ip_space", "sentence": SENTENCE_AWS_SPACE, "section": SECTION},
    )
