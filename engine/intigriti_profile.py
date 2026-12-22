# -*- coding: utf-8 -*-
"""Turn an Intigriti program's rules of engagement into a program profile.

engine.program_profiles holds one profile per program: what that program's
policy says, field by field, with the quote for each. For a HackerOne program a
person reads the policy once and writes the profile by hand. Intigriti publishes
the same facts as fields, so this module writes the profile itself, in the shape
the gate (engine.program_profiles.automation_verdict), the run planner
(engine.pipeline) and the program card already read. Nothing downstream needs to
know which source the profile came from.

The four fields that matter, and what each one means:

automatedTooling   the maximum requests per second the program allows automated
                   tooling. An integer is a permission at that rate. A null is
                   "not applicable", which is what the program page shows, and
                   is recorded as a rate the field does not state: it is not a
                   refusal, and the program's prose still decides through the
                   keyword rules. A zero is not a permission at any rate.
userAgent          the user agent to send, sometimes written with a
                   "User-Agent:" prefix.
requestHeader      the header to send, written "Name: value" (Intigriti's own
                   example is "X-Bug-Bounty: <username>").
safeHarbour        whether the program offers safe harbour. A program without it
                   is not refusing testing; it is not waiving anything either,
                   and the card says so.

Both the header and the user agent are written with a <username> placeholder,
so the researcher's own Intigriti username is needed to render them. A value
that still carries the placeholder when it reaches a run is a problem the
pipeline refuses on, rather than a header sent with the literal text
"<username>" in it.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from . import intigriti_api, program_profiles
from .intigriti_api import Program, RulesOfEngagement, TestingRequirements

USERNAME_PLACEHOLDER = "<username>"
# The username placeholder is not written one way. Intigriti's own example uses
# "<username>", and programs publish "{Username}" and "{username}" as well; a
# client that knows one spelling refuses the others as an unfillable header,
# which on the programs that use them is every run. All three are filled, and
# anything left over is still a problem rather than a literal sent to the
# program.
_PLACEHOLDER_RE = re.compile(r"(?:<\s*username\s*>|\{\s*username\s*\})", re.I)
_UA_PREFIX_RE = re.compile(r"^\s*user-agent\s*:\s*", re.I)

SECTION_TESTING = "Testing requirements"
SECTION_RULES = "Rules of engagement"


def _quote(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _automation_entry(requirements: TestingRequirements) -> Dict[str, Any]:
    """What the program says about automated tooling, in the gate's vocabulary.

    "allowed" is only written when the field states a rate above zero. A null
    rate is "not_stated" with a note saying what the page shows instead, and a
    zero is "forbidden": zero requests per second is not a permission to run
    anything, and reading it as one would turn a program that allows nothing
    into a program that allows everything.
    """
    rate = requirements.automated_tooling
    if rate is None:
        return {
            "state": "not_stated",
            "quote": None,
            "section": SECTION_TESTING,
            "note": (
                "The rules of engagement state no maximum rate for automated tooling "
                "(the field is empty, which the program page shows as \"Not applicable\"). "
                "A limit may still be written in the rules of engagement text, which the "
                "keyword rules read."
            ),
            "field": "rulesOfEngagement.content.testingRequirements.automatedTooling",
        }
    if rate <= 0:
        return {
            "state": "forbidden",
            "quote": _quote(
                "The program's rules of engagement set automated tooling to %d requests "
                "per second." % rate
            ),
            "section": SECTION_TESTING,
            "note": (
                "A rate of zero is not a permission to run automated tooling at any speed."
            ),
            "field": "rulesOfEngagement.content.testingRequirements.automatedTooling",
        }
    return {
        "state": "allowed",
        "quote": _quote(
            "Automated tooling is allowed at a maximum of %d requests per second."
            % rate
        ),
        "section": SECTION_TESTING,
        "note": (
            "The program states this rate as a field on its rules of engagement, not in "
            "prose, so it is applied as written."
        ),
        "field": "rulesOfEngagement.content.testingRequirements.automatedTooling",
    }


def _rate_entry(requirements: TestingRequirements) -> Dict[str, Any]:
    rate = requirements.automated_tooling
    if rate is None or rate <= 0:
        return {
            "state": "not_stated",
            "quote": None,
            "section": SECTION_TESTING,
            "note": (
                "The program's rules of engagement do not state a requests-per-second "
                "rate for automated tooling."
                if rate is None
                else "The program states a rate of zero requests per second."
            ),
            "per_second": rate,
        }
    return {
        "state": "stated",
        "quote": _quote("Automated tooling: a maximum of %d requests per second." % rate),
        "section": SECTION_TESTING,
        "note": "Read from the program's rules of engagement as a number, not from prose.",
        "per_second": rate,
        "per_minute": rate * 60,
    }


def _user_agent_value(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    value = _UA_PREFIX_RE.sub("", raw).strip()
    return value or None


def _render(value: Optional[str], username: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Fill the username placeholder. Returns (value, problem)."""
    if not value:
        return None, None
    if not _PLACEHOLDER_RE.search(value):
        return value, None
    if not username:
        return value, (
            "the program requires %r, which names your Intigriti username, and this "
            "deployment has none" % value
        )
    return _PLACEHOLDER_RE.sub(username, value), None


# An HTTP header name: RFC 7230's token characters, which is what a program can
# publish and what http.client will accept.
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


def parse_header_pairs(raw: Optional[str], username: Optional[str] = None) -> Tuple[Dict[str, str], List[str]]:
    """A program's requestHeader string as headers, and the parts that are not.

    Intigriti writes this field as "Name: value", and every example in its own
    documentation uses the researcher's username as the value ("X-Bug-Bounty:
    <username>", "X-Intigriti-Username: <username>"). A program can also publish
    the bare header name with no value at all: Coca-Cola's VDP publishes
    "UA-Intigriti". Refusing that made the program permanently unrunnable, which
    is a worse outcome than the one the refusal was guarding against, so a bare
    name is sent with the researcher's username as its value, which is what the
    documented form of the same requirement means.

    Two things are still refused rather than sent: a bare name when there is no
    username to give it, and a value that still carries an unfilled placeholder.
    A part that names no header at all (spaces, empty) is refused as before.
    """
    headers: Dict[str, str] = {}
    problems: List[str] = []
    if not raw or not str(raw).strip():
        return headers, problems
    parts: List[str] = []
    for line in str(raw).replace("\r", "\n").split("\n"):
        parts.extend(piece for piece in line.split(",") if piece.strip())
    for part in parts:
        text = part.strip()
        if not text:
            continue
        if ":" not in text:
            if HEADER_NAME_RE.match(text):
                if not username:
                    problems.append(
                        "the program requires the header %r with your Intigriti username as "
                        "its value, and this deployment has none" % text
                    )
                    continue
                headers[text] = str(username).strip()
                continue
            problems.append(
                "the required request header %r does not name a header, so it cannot be sent" % text
            )
            continue
        name, _, value = text.partition(":")
        name = name.strip()
        value = value.strip()
        if not name or not HEADER_NAME_RE.match(name):
            problems.append(
                "the required request header %r does not name a header, so it cannot be sent"
                % text
            )
            continue
        if _PLACEHOLDER_RE.search(value):
            problems.append(
                "the required request header %r still carries the username placeholder, "
                "and this deployment has no Intigriti username to fill it" % text
            )
            continue
        headers[name] = value
    return headers, problems


def _identification_entries(
    requirements: TestingRequirements, username: Optional[str]
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """The user agent and header the program requires, rendered and quoted."""
    entries: List[Dict[str, Any]] = []
    problems: List[str] = []
    user_agent, agent_problem = _render(_user_agent_value(requirements.user_agent), username)
    if agent_problem:
        problems.append(agent_problem)
    if user_agent:
        entries.append(
            {
                "kind": "user_agent",
                "state": "stated",
                "value": user_agent,
                "quote": _quote("User agent: %s" % user_agent),
                "section": SECTION_TESTING,
            }
        )
    header, header_problem = _render(requirements.request_header, username)
    if header_problem:
        problems.append(header_problem)
    if header:
        entries.append(
            {
                "kind": "request_header",
                "state": "stated",
                "value": header,
                "quote": _quote("Request header: %s" % header),
                "section": SECTION_TESTING,
            }
        )
    if not entries:
        entries.append(
            {
                "kind": "identification",
                "state": "not_stated",
                "value": None,
                "quote": None,
                "section": SECTION_TESTING,
                "note": (
                    "The rules of engagement require no user agent or request header, so "
                    "no identifying header is added for this program."
                ),
            }
        )
    return entries, problems


def _safe_harbour_entry(rules: Optional[RulesOfEngagement]) -> Dict[str, Any]:
    value = rules.safe_harbour if rules else None
    if value is True:
        return {
            "state": "stated",
            "value": True,
            "quote": _quote("The program offers safe harbour for good-faith research."),
            "section": SECTION_RULES,
        }
    if value is False:
        return {
            "state": "stated",
            "value": False,
            "quote": _quote("The program's rules of engagement record no safe harbour."),
            "section": SECTION_RULES,
            "note": (
                "No safe harbour means the program does not waive legal action for testing "
                "it authorises. That is not a refusal to test, and this app does not treat "
                "it as one, but the run record says so."
            ),
        }
    return {
        "state": "not_stated",
        "value": None,
        "quote": None,
        "section": SECTION_RULES,
        "note": "The rules of engagement do not say whether safe harbour applies.",
    }


def build_profile(
    program: Program,
    *,
    username: Optional[str] = None,
    retrieved_via: str = "intigriti_researcher_api",
) -> Dict[str, Any]:
    """One Intigriti program as a profile the gate, the planner and the card read."""
    rules = program.rules
    requirements = rules.requirements if rules else TestingRequirements()
    identification, problems = _identification_entries(requirements, username)
    # A header whose username could not be filled is not parsed into a header
    # at all: there is nothing that could be sent, and the render has already
    # said why (that message is in `problems`).
    rendered_header, header_render_problem = _render(requirements.request_header, username)
    if header_render_problem:
        headers, header_problems = {}, []
    else:
        headers, header_problems = parse_header_pairs(rendered_header, username)
    rate_entry = _rate_entry(requirements)
    automation = _automation_entry(requirements)

    profile: Dict[str, Any] = {
        "handle": program.handle or program.program_id,
        "name": program.name or program.handle,
        "aliases": [name for name in (program.program_id, program.handle) if name],
        "source": {
            "url": program.web_link or None,
            "fetched_at": program.fetched_at,
            "retrieved_via": retrieved_via,
            # No snapshot: this profile was not read out of a saved policy text.
            # program_profiles skips the quote check when there is no snapshot,
            # and its automation_section falls back to the section recorded here.
            "snapshot": None,
            "program_id": program.program_id,
            "domains_version_id": program.domains_version_id,
            "rules_version_id": rules.version_id if rules else None,
            "rules_created_at": rules.created_iso if rules else None,
        },
        "automation": automation,
        "request_rate": rate_entry,
        "identification": identification,
        "testing_window": {
            "state": "not_stated",
            "quote": None,
            "section": SECTION_RULES,
            "note": (
                "The rules of engagement are free text and this build does not read a "
                "testing window out of them; the text is on the card as published."
            ),
        },
        "safe_harbour": _safe_harbour_entry(rules),
        "required_headers": {
            "headers": headers,
            # The same fault can be reported by the render and by the parse; a
            # reader does not need to be told twice.
            "problems": list(dict.fromkeys(problems + header_problems)),
            "section": SECTION_TESTING,
        },
        "intigriti": {
            "program_id": program.program_id,
            "handle": program.handle,
            "status": program.status or None,
            "type": program.type or None,
            "confidentiality": program.confidentiality or None,
            "min_bounty": program.min_bounty,
            "max_bounty": program.max_bounty,
            "web_link": program.web_link or None,
            "automated_tooling_per_second": requirements.automated_tooling,
            "user_agent": requirements.user_agent,
            "request_header": requirements.request_header,
            "intigriti_me": requirements.intigriti_me,
            "safe_harbour": rules.safe_harbour if rules else None,
            "rules_version_id": rules.version_id if rules else None,
            "domains_version_id": program.domains_version_id,
            "rules_description": rules.description if rules else None,
            "domain_count": len(program.domains),
        },
    }
    if rules is None:
        profile["notes"] = [
            "This program has published no rules of engagement, so the profile carries no "
            "automation posture and the keyword rules decide."
        ]
    return profile


def profile_from_scope(
    scope: intigriti_api.ProgramScope, *, username: Optional[str] = None
) -> Dict[str, Any]:
    """The profile for a program already fetched as a scope object."""
    program = Program(
        program_id=scope.program_id,
        handle=scope.program,
        name=scope.program_name,
        domains=(),
        domains_version_id=scope.domains_version_id,
        rules=scope.rules,
        fetched_at=scope.fetched_at,
        web_link=scope.web_link,
    )
    return build_profile(program, username=username)


def rate_per_second(profile: Optional[Dict[str, Any]]) -> Optional[int]:
    """The requests-per-second rate the program states, or None.

    A profile is a profile whichever source built it, so the reading lives in
    engine.program_profiles and this is the Intigriti-facing name for it. Two
    readers of one field drift the moment one of them learns a new state.
    """
    return program_profiles.stated_rate_per_second(profile)


def headers_of(profile: Optional[Dict[str, Any]]) -> Tuple[Dict[str, str], List[str]]:
    """The headers a run against this program must send, and the ones it cannot."""
    block = program_profiles.required_headers(profile)
    return block["headers"], block["problems"]


def describe(profile: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The card header for an Intigriti profile: whose rules, read when, from where."""
    if not profile:
        return None
    block = profile.get("intigriti") or {}
    return {
        "handle": profile.get("handle"),
        "name": profile.get("name"),
        "program_id": block.get("program_id"),
        "url": block.get("web_link"),
        "status": block.get("status"),
        "type": block.get("type"),
        "rules_version_id": block.get("rules_version_id"),
        "domains_version_id": block.get("domains_version_id"),
        "retrieved_via": (profile.get("source") or {}).get("retrieved_via"),
        "fetched_at": (profile.get("source") or {}).get("fetched_at"),
        "rate_per_second": rate_per_second(profile),
        "safe_harbour": block.get("safe_harbour"),
    }
