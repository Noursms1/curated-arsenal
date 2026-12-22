# -*- coding: utf-8 -*-
"""The platform as a refusal dimension, and never as a price.

One subscription covers one catalogue on both platforms. What differs between
HackerOne and Intigriti is not what the product costs and not what it can do:
it is which of the same capabilities each platform's own terms permit, on what
conditions, and on what basis. That difference is data
(`config/platform_profiles.json`), not a branch in a route, so a third platform
is a document rather than a refactor.

Two rules hold the module together.

**A profile may only ever refuse.** The plan decides what is granted; `answer`
asks `engine.entitlement` first and returns its refusal unchanged. A profile can
subtract from that grant and can never add to it, and the document cannot even
express a price: a key that would make it one - `price`, `charge`, `amount`,
`currency`, `fee`, `rate_limit_per_minute` and the rest of `FORBIDDEN_KEYS` - is
an error wherever it appears, at any depth. The asymmetry is the design, so a
test enforces it as well as the schema: for every plan, every capability, every
platform and every record, `answer(...)["granted"]` implies
`entitlement.granted(...)["granted"]`.

**Silence is not permission.** A capability the profile does not mention is
`not_profiled`: not a refusal and not a grant, but a statement that the
platform's terms are not recorded as touching it, and the plan still decides.
A capability the profile marks `conditional` is not granted until the record
carries the answers its conditions name - the sentence is the platform's, the
answers are the run's, and a run that cannot show them is refused rather than
assumed compliant.

Every basis names the document, the section, the URL and the day it was read,
with the sentence the state rests on. A state without a source is an opinion,
and this module does not record opinions as platform terms.
"""
from __future__ import annotations

import json
import os
import re
import threading
from typing import Any, Dict, List, Optional

from engine import entitlement

PLATFORMS_FILE = os.path.join("config", "platform_profiles.json")
PLATFORM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

PERMITTED = "permitted"
CONDITIONAL = "conditional"
REFUSED = "refused"
NOT_PROFILED = "not_profiled"
STATES = (PERMITTED, CONDITIONAL, REFUSED)

TERMS = "platform_terms"
OWNER = "owner_decision"
UNSTATED = "not_addressed"
BASIS_KINDS = (TERMS, OWNER, UNSTATED)

# The conditions a platform can attach to a capability. A closed set, so a
# condition the record cannot answer cannot be written into a profile.
AI_USE_RECORDED = "ai_use_recorded"
RESEARCHER_ATTESTATION = "researcher_attestation"
HUMAN_VALIDATION = "human_validation"
PROGRAM_COLLABORATION = "program_collaboration_enabled"
CONDITIONS = (AI_USE_RECORDED, RESEARCHER_ATTESTATION, HUMAN_VALIDATION,
              PROGRAM_COLLABORATION)

# Why a capability was granted or refused on a platform. A closed set, so a
# refusal a reader cannot look up cannot happen.
REASONS = (
    "granted",
    "condition_met",
    "platform_unknown",
    "capability_unknown",
    "platform_refuses",
    "condition_unmet",
    "no_platform_rule",
)

# A key that would turn a profile into a price list. Presence anywhere in the
# document is an error, at any depth, because a profile that could carry a price
# could raise one, and the whole point is that it cannot.
FORBIDDEN_KEYS = frozenset({
    "price", "prices", "pricing", "charge", "charges", "amount", "amounts",
    "currency", "currencies", "fee", "fees", "cost", "costs", "surcharge",
    "surcharges", "discount", "discounts", "uplift", "markup",
    "rate_limit", "rate_limit_per_minute", "plan_price", "unit_price",
})

_PLATFORM_KEYS = frozenset({"id", "label", "capabilities", "settlement", "notes"})
_CAPABILITY_KEYS = frozenset({"capability", "state", "conditions", "obligation",
                             "basis"})
_BASIS_KEYS = frozenset({"kind", "document", "section", "url", "effective",
                         "read_at", "quote", "also_quotes", "note"})
_SETTLEMENT_KEYS = frozenset({"collaboration", "split", "third_party_payment"})
_SPLIT_KEYS = frozenset({"state", "unit", "minimum_percent", "maximum_percent",
                         "fractional_allowed", "maximum_collaborators",
                         "requires_program_access", "basis"})
_TERM_KEYS = frozenset({"state", "basis"})
_TOP_KEYS = frozenset({"version", "read_at", "platforms"})

SPLIT_UNITS = ("whole_percent", "weight")


class ProfileError(ValueError):
    """A platform profile this build cannot read, with the reason it names."""


def _walk(node: Any, path: str = ""):
    """Every key in the document, with the path it was found at."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = "%s.%s" % (path, key) if path else str(key)
            yield here, str(key)
            for item in _walk(value, here):
                yield item
    elif isinstance(node, list):
        for index, value in enumerate(node):
            for item in _walk(value, "%s[%d]" % (path, index)):
                yield item


def _check_keys(node: Any, allowed: frozenset, where: str) -> None:
    if not isinstance(node, dict):
        raise ProfileError("%s must be an object" % where)
    extra = sorted(set(node) - allowed)
    if extra:
        raise ProfileError("%s carries keys this build does not read: %s"
                           % (where, ", ".join(extra)))


def _check_no_prices(payload: Any) -> None:
    for path, key in _walk(payload):
        if key.strip().lower() in FORBIDDEN_KEYS:
            raise ProfileError(
                "a platform profile may only ever refuse: %r at %s would let it "
                "carry a price or a charge" % (key, path or "<document>"))


def _basis(raw: Any, where: str) -> Dict[str, Any]:
    """The source a state rests on, checked rather than trusted."""
    _check_keys(raw, _BASIS_KEYS, where)
    kind = str(raw.get("kind") or "").strip()
    if kind not in BASIS_KINDS:
        raise ProfileError("%s.kind %r is not one of %s"
                           % (where, kind, ", ".join(BASIS_KINDS)))
    quote = raw.get("quote")
    note = raw.get("note")
    document = str(raw.get("document") or "").strip()
    if not document:
        raise ProfileError("%s names no document" % where)
    if kind == TERMS:
        # A platform term is a sentence somebody read. Without the sentence, or
        # at least a note saying where it is and that it was not copied, the
        # state is an opinion wearing a source's clothes.
        if not (isinstance(quote, str) and quote.strip()) and not (isinstance(note, str) and note.strip()):
            raise ProfileError("%s is recorded as platform terms with no quote and no note"
                               % where)
    also = raw.get("also_quotes") or []
    if not isinstance(also, list) or not all(isinstance(item, str) for item in also):
        raise ProfileError("%s.also_quotes must be a list of strings" % where)
    return {
        "kind": kind,
        "document": document,
        "section": str(raw.get("section") or "").strip() or None,
        "url": str(raw.get("url") or "").strip() or None,
        "effective": str(raw.get("effective") or "").strip() or None,
        "read_at": str(raw.get("read_at") or "").strip() or None,
        "quote": (quote.strip() if isinstance(quote, str) and quote.strip() else None),
        "also_quotes": [item.strip() for item in also if item.strip()],
        "note": str(note or "").strip() or None,
    }


def _capability_entry(raw: Any, where: str) -> Dict[str, Any]:
    _check_keys(raw, _CAPABILITY_KEYS, where)
    name = str(raw.get("capability") or "").strip()
    if name not in entitlement.ids():
        raise ProfileError("%s names %r, which is not a capability the money model knows"
                           % (where, name))
    state = str(raw.get("state") or "").strip()
    if state not in STATES:
        raise ProfileError("%s.state %r is not one of %s" % (where, state, ", ".join(STATES)))
    conditions = raw.get("conditions") or []
    if not isinstance(conditions, list) or not all(isinstance(item, str) for item in conditions):
        raise ProfileError("%s.conditions must be a list of strings" % where)
    unknown = [item for item in conditions if item not in CONDITIONS]
    if unknown:
        raise ProfileError("%s names conditions this build cannot check: %s"
                           % (where, ", ".join(sorted(set(unknown)))))
    if state == CONDITIONAL and not conditions:
        raise ProfileError("%s is conditional with no condition to check, which is a "
                           "grant wearing a condition's clothes" % where)
    obligation = str(raw.get("obligation") or "").strip() or None
    if state == CONDITIONAL and not obligation:
        raise ProfileError("%s is conditional and does not carry the sentence that "
                           "imposes the condition, so the refusal could only cite a "
                           "permission" % where)
    if state != CONDITIONAL and conditions:
        raise ProfileError("%s is %s and carries conditions, so the state and the "
                           "conditions disagree" % (where, state))
    return {
        "capability": name,
        "state": state,
        "conditions": list(dict.fromkeys(conditions)),
        "obligation": obligation,
        "basis": _basis(raw.get("basis"), where + ".basis"),
    }


def _split_entry(raw: Any, where: str) -> Dict[str, Any]:
    _check_keys(raw, _SPLIT_KEYS, where)
    state = str(raw.get("state") or "").strip()
    if state not in ("available", "unavailable", UNSTATED):
        raise ProfileError("%s.state %r is not available, unavailable or %s"
                           % (where, state, UNSTATED))
    unit = str(raw.get("unit") or "").strip() or None
    if state == "available" and unit not in SPLIT_UNITS:
        raise ProfileError("%s is available and names no unit from %s"
                           % (where, ", ".join(SPLIT_UNITS)))
    minimum = raw.get("minimum_percent")
    maximum = raw.get("maximum_percent")
    for label, value in (("minimum_percent", minimum), ("maximum_percent", maximum)):
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))):
            raise ProfileError("%s.%s must be a number" % (where, label))
    if minimum is not None and maximum is not None and not (0 < minimum <= maximum <= 100):
        raise ProfileError("%s states a range that cannot be a share of a reward" % where)
    maximum_collaborators = raw.get("maximum_collaborators")
    if maximum_collaborators is not None and (
            isinstance(maximum_collaborators, bool) or not isinstance(maximum_collaborators, int)
            or maximum_collaborators < 1):
        raise ProfileError("%s.maximum_collaborators must be a positive integer or null" % where)
    fractional = raw.get("fractional_allowed")
    if fractional is not None and not isinstance(fractional, bool):
        raise ProfileError("%s.fractional_allowed must be a boolean" % where)
    access = raw.get("requires_program_access")
    if access is not None and not isinstance(access, bool):
        raise ProfileError("%s.requires_program_access must be a boolean" % where)
    return {
        "state": state,
        "unit": unit,
        "minimum_percent": minimum,
        "maximum_percent": maximum,
        "fractional_allowed": bool(fractional) if fractional is not None else None,
        "maximum_collaborators": maximum_collaborators,
        "requires_program_access": bool(access) if access is not None else None,
        "basis": _basis(raw.get("basis"), where + ".basis"),
    }


def _term_entry(raw: Any, where: str) -> Dict[str, Any]:
    _check_keys(raw, _TERM_KEYS, where)
    state = str(raw.get("state") or "").strip()
    if state not in ("described", "permitted", "not_permitted", UNSTATED):
        raise ProfileError("%s.state %r is not one this build reads" % (where, state))
    return {"state": state, "basis": _basis(raw.get("basis"), where + ".basis")}


def _platform_entry(raw: Any, where: str) -> Dict[str, Any]:
    _check_keys(raw, _PLATFORM_KEYS, where)
    platform_id = str(raw.get("id") or "").strip().lower()
    if not PLATFORM_ID_RE.match(platform_id):
        raise ProfileError("%s has an invalid id: %r" % (where, raw.get("id")))
    capabilities = raw.get("capabilities") or []
    if not isinstance(capabilities, list):
        raise ProfileError("%s.capabilities must be a list" % where)
    seen = set()
    entries = []
    for index, item in enumerate(capabilities):
        entry = _capability_entry(item, "%s.capabilities[%d]" % (where, index))
        if entry["capability"] in seen:
            raise ProfileError("%s profiles %r twice" % (where, entry["capability"]))
        seen.add(entry["capability"])
        entries.append(entry)
    settlement = raw.get("settlement") or {}
    _check_keys(settlement, _SETTLEMENT_KEYS, where + ".settlement")
    return {
        "id": platform_id,
        "label": str(raw.get("label") or platform_id.title()).strip(),
        "capabilities": entries,
        "settlement": {
            "collaboration": _term_entry(settlement.get("collaboration") or {},
                                         where + ".settlement.collaboration"),
            "split": _split_entry(settlement.get("split") or {},
                                  where + ".settlement.split"),
            "third_party_payment": _term_entry(settlement.get("third_party_payment") or {},
                                               where + ".settlement.third_party_payment"),
        },
        "notes": str(raw.get("notes") or "").strip() or None,
    }


def parse(payload: Any) -> Dict[str, Any]:
    """The whole document, validated, or the reason it cannot be read."""
    _check_no_prices(payload)
    _check_keys(payload, _TOP_KEYS, "the platform profiles file")
    raw_platforms = payload.get("platforms")
    if not isinstance(raw_platforms, list) or not raw_platforms:
        raise ProfileError("'platforms' must be a non-empty list")
    platforms: List[Dict[str, Any]] = []
    seen = set()
    for index, item in enumerate(raw_platforms):
        entry = _platform_entry(item, "platforms[%d]" % index)
        if entry["id"] in seen:
            raise ProfileError("duplicate platform id: %s" % entry["id"])
        seen.add(entry["id"])
        platforms.append(entry)
    return {
        "version": payload.get("version"),
        "read_at": str(payload.get("read_at") or "").strip() or None,
        "platforms": platforms,
    }


class PlatformCatalogue:
    """The profiles this deployment can read, cached on the file's mtime."""

    def __init__(self, path: Optional[str] = None, base_dir: Optional[str] = None):
        base = os.path.abspath(base_dir or os.getcwd())
        configured = path or PLATFORMS_FILE
        self.path = configured if os.path.isabs(configured) else os.path.join(base, configured)
        self._lock = threading.Lock()
        self._mtime: Optional[float] = None
        self._platforms: List[Dict[str, Any]] = []
        self._read_at: Optional[str] = None
        self._error: Optional[str] = None

    def _load(self) -> None:
        with self._lock:
            try:
                mtime = os.path.getmtime(self.path)
            except OSError:
                self._platforms, self._mtime, self._error = [], None, "no platform profiles file"
                return
            if self._mtime == mtime:
                return
            try:
                with open(self.path, "r", encoding="utf-8") as handle:
                    document = parse(json.load(handle))
            except (OSError, ValueError) as exc:
                self._platforms, self._read_at = [], None
                self._mtime, self._error = mtime, str(exc)
                return
            self._platforms = document["platforms"]
            self._read_at = document["read_at"]
            self._mtime, self._error = mtime, None

    @property
    def platforms(self) -> List[Dict[str, Any]]:
        self._load()
        return self._platforms

    @property
    def load_error(self) -> Optional[str]:
        self._load()
        return self._error

    @property
    def read_at(self) -> Optional[str]:
        self._load()
        return self._read_at

    def ids(self) -> List[str]:
        return [platform["id"] for platform in self.platforms]

    def record_for(self, platform: Any) -> Optional[Dict[str, Any]]:
        wanted = str(platform or "").strip().lower()
        for entry in self.platforms:
            if entry["id"] == wanted:
                return entry
        return None

    def summary(self) -> Dict[str, Any]:
        return {
            "read_at": self.read_at,
            "platforms": [
                {"id": entry["id"], "label": entry["label"],
                 "capabilities": len(entry["capabilities"]),
                 "split": entry["settlement"]["split"]["state"]}
                for entry in self.platforms
            ],
            "load_error": self.load_error,
        }


_DEFAULT: Optional[PlatformCatalogue] = None
_DEFAULT_LOCK = threading.Lock()


def default_catalogue() -> PlatformCatalogue:
    global _DEFAULT
    with _DEFAULT_LOCK:
        if _DEFAULT is None:
            _DEFAULT = PlatformCatalogue()
        return _DEFAULT


# --------------------------------------------------------------------------
# What a platform's own terms say about one capability
# --------------------------------------------------------------------------
def _ai_block(record: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(record, dict):
        return None
    block = record.get("ai")
    return block if isinstance(block, dict) else None


def _non_empty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _attested(block: Dict[str, Any]) -> bool:
    attestation = block.get("attestation")
    if not isinstance(attestation, dict):
        return False
    for field in ("directly_discovered", "tested", "understood"):
        if attestation.get(field) is not True:
            return False
    return _non_empty(attestation.get("by"))


def _condition_met(condition: str, record: Any) -> bool:
    """Whether this record answers this condition.

    A condition about AI is about a run that used AI. A record that says, in so
    many words, that no AI was used answers the disclosure condition by stating
    the fact; a record that says nothing does not, because silence is not the
    same statement.
    """
    block = _ai_block(record)
    if condition == PROGRAM_COLLABORATION:
        if not isinstance(record, dict):
            return False
        return str(record.get("program_collaboration") or "").strip().lower() == "enabled"
    if block is None:
        return False
    used = block.get("used")
    if not isinstance(used, bool):
        return False
    if not used:
        return True
    if condition == AI_USE_RECORDED:
        return _non_empty(block.get("when")) and _non_empty(block.get("how"))
    if condition == RESEARCHER_ATTESTATION:
        return _attested(block)
    if condition == HUMAN_VALIDATION:
        return _non_empty(block.get("validated_by"))
    return False


def missing_conditions(conditions: Any, record: Any) -> List[str]:
    """The conditions this record does not answer, in the profile's own words."""
    return [condition for condition in conditions or []
            if condition in CONDITIONS and not _condition_met(condition, record)]


def basis_of(entry: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    return dict(entry["basis"]) if isinstance(entry, dict) and entry.get("basis") else None


def _state_sentence(name: str, platform: Dict[str, Any], entry: Dict[str, Any],
                    missing: List[str]) -> str:
    basis = entry["basis"]
    where = basis["document"]
    if basis["section"]:
        where = "%s, %s" % (where, basis["section"])
    if entry["state"] == REFUSED:
        return ("Refused on %s: %s does not permit it. %s" %
                (platform["label"], where, basis["quote"] or basis["note"] or ""))
    if entry["state"] == CONDITIONAL and missing:
        return ("Refused on %s: the record does not carry %s, and %s makes them a "
                "condition of this capability. %s" %
                (platform["label"], ", ".join(missing), where,
                 entry.get("obligation") or basis["quote"] or basis["note"] or ""))
    if entry["state"] == CONDITIONAL:
        return ("Granted on %s, conditionally: the record carries %s, which is what %s "
                "requires." % (platform["label"], ", ".join(entry["conditions"]), where))
    return "Granted on %s: %s permits it." % (platform["label"], where)


def allowance(capability: Any, platform: Any,
              catalogue: Optional[PlatformCatalogue] = None) -> Dict[str, Any]:
    """What this platform's own profile says about this capability, record or not.

    No plan is read here: this is the platform dimension on its own, and the
    plan is asked in `answer`, after it.
    """
    store = catalogue or default_catalogue()
    wanted = str(platform or "").strip().lower()
    entry_platform = store.record_for(wanted)
    name = str(capability or "").strip()
    if entry_platform is None:
        return {
            "capability": name, "platform": wanted or None, "state": "unknown",
            "conditions": [], "basis": None, "granted": False,
            "reason": "platform_unknown",
            "sentence": ("Refused: %r is not a platform this build holds a profile for, and a "
                         "settlement or a capability on an unnamed platform is a guess."
                         % (platform,)),
        }
    if name not in entitlement.ids():
        return {
            "capability": name, "platform": entry_platform["id"], "state": "unknown",
            "conditions": [], "basis": None, "granted": False,
            "reason": "capability_unknown",
            "sentence": ("Refused: %r is not a capability this build knows, so no profile can "
                         "speak for it." % (capability,)),
        }
    entry = next((item for item in entry_platform["capabilities"]
                  if item["capability"] == name), None)
    if entry is None:
        return {
            "capability": name, "platform": entry_platform["id"], "state": NOT_PROFILED,
            "conditions": [], "obligation": None, "basis": None, "granted": True,
            "reason": "no_platform_rule",
            "sentence": ("No platform rule: %s's terms are not recorded as touching this "
                         "capability, so the plan decides it alone." % entry_platform["label"]),
        }
    if entry["state"] == REFUSED:
        return {
            "capability": name, "platform": entry_platform["id"], "state": REFUSED,
            "conditions": [], "obligation": entry.get("obligation"),
            "basis": basis_of(entry), "granted": False,
            "reason": "platform_refuses",
            "sentence": _state_sentence(name, entry_platform, entry, []),
        }
    if entry["state"] == CONDITIONAL:
        # Conditions are checked against a record, and there is none yet: the
        # capability is available in principle and unproven in fact.
        return {
            "capability": name, "platform": entry_platform["id"], "state": CONDITIONAL,
            "conditions": list(entry["conditions"]),
            "obligation": entry.get("obligation"), "basis": basis_of(entry),
            "granted": False, "reason": "condition_unmet",
            "sentence": ("Not yet granted on %s: %s makes this capability conditional on %s, "
                         "and no record has answered it. %s"
                         % (entry_platform["label"], entry["basis"]["document"],
                            ", ".join(entry["conditions"]),
                            entry["basis"]["quote"] or entry["basis"]["note"] or "")),
        }
    return {
        "capability": name, "platform": entry_platform["id"], "state": PERMITTED,
        "conditions": [], "obligation": None, "basis": basis_of(entry), "granted": True,
        "reason": "granted",
        "sentence": _state_sentence(name, entry_platform, entry, []),
    }


def answer(capability: Any, plan: Any, platform: Any, record: Any = None,
           catalogue: Optional[PlatformCatalogue] = None) -> Dict[str, Any]:
    """The plan's answer, then the platform's, in that order.

    The plan is asked first and its refusal is returned as it stands: a profile
    cannot grant what the plan does not, which is the asymmetry this module
    exists to hold.
    """
    base = entitlement.granted(capability, plan)
    platform_answer = allowance(capability, platform, catalogue)
    if not base["granted"]:
        return dict(base, platform=platform_answer.get("platform"),
                    platform_state=platform_answer.get("state"), basis=None)
    if platform_answer["reason"] == "platform_unknown":
        return dict(base, granted=False, reason="platform_unknown",
                    sentence=platform_answer["sentence"], platform=None,
                    platform_state="unknown", basis=None)
    if platform_answer["state"] == REFUSED:
        return dict(base, granted=False, reason="platform_refuses",
                    sentence=platform_answer["sentence"],
                    platform=platform_answer["platform"], platform_state=REFUSED,
                    basis=platform_answer["basis"])
    if platform_answer["state"] == CONDITIONAL:
        missing = missing_conditions(platform_answer["conditions"], record)
        if missing:
            return dict(base, granted=False, reason="condition_unmet",
                        sentence=_state_sentence(capability, {"label": platform_answer["platform"]},
                                                 {"state": CONDITIONAL,
                                                  "conditions": platform_answer["conditions"],
                                                  "basis": platform_answer["basis"]},
                                                 missing),
                        platform=platform_answer["platform"],
                        platform_state=CONDITIONAL,
                        missing=missing,
                        basis=platform_answer["basis"])
        return dict(base, granted=True, reason="condition_met",
                    sentence=("Granted on %s: the record carries %s, which is what %s "
                              "requires." % (platform_answer["platform"],
                                             ", ".join(platform_answer["conditions"]),
                                             platform_answer["basis"]["document"])),
                    platform=platform_answer["platform"],
                    platform_state=CONDITIONAL, missing=[],
                    basis=platform_answer["basis"])
    return dict(base, granted=True, reason=base["reason"],
                sentence=base["sentence"], platform=platform_answer["platform"],
                platform_state=platform_answer["state"], missing=[], basis=None)


def split(platform: Any, catalogue: Optional[PlatformCatalogue] = None) -> Dict[str, Any]:
    """The platform's own rule for sharing a reward, or why there is no rule."""
    store = catalogue or default_catalogue()
    entry_platform = store.record_for(platform)
    if entry_platform is None:
        return {
            "platform": None, "available": False, "reason": "platform_unknown",
            "unit": None, "minimum_percent": None, "maximum_percent": None,
            "fractional_allowed": None, "maximum_collaborators": None,
            "requires_program_access": None, "basis": None,
            "sentence": ("Unavailable: %r is not a platform this build holds a profile for, so "
                         "no platform's rule can be applied to a split." % (platform,)),
        }
    rule = entry_platform["settlement"]["split"]
    basis = basis_of(rule)
    if rule["state"] != "available":
        return {
            "platform": entry_platform["id"], "available": False,
            "reason": "split_unavailable_on_platform",
            "unit": None, "minimum_percent": None, "maximum_percent": None,
            "fractional_allowed": None, "maximum_collaborators": None,
            "requires_program_access": None, "basis": basis,
            "sentence": ("Unavailable: %s is recorded as having no reward-sharing mechanism "
                         "this product can use. %s" %
                         (entry_platform["label"], (basis or {}).get("quote") or "")),
        }
    return {
        "platform": entry_platform["id"], "available": True, "reason": None,
        "unit": rule["unit"],
        "minimum_percent": rule["minimum_percent"],
        "maximum_percent": rule["maximum_percent"],
        "fractional_allowed": rule["fractional_allowed"],
        "maximum_collaborators": rule["maximum_collaborators"],
        "requires_program_access": rule["requires_program_access"],
        "basis": basis,
        "sentence": ("Available: %s splits a reward on %s, %s to %s%s. %s" %
                     (entry_platform["label"], rule["unit"],
                      rule["minimum_percent"], rule["maximum_percent"],
                      ", fractions allowed" if rule["fractional_allowed"] else
                      ", whole numbers only",
                      (basis or {}).get("quote") or "")),
    }


def third_party_payment(platform: Any,
                        catalogue: Optional[PlatformCatalogue] = None) -> Dict[str, Any]:
    """Whether the platform's terms address paying a third party out of a reward.

    `not_addressed` is the honest answer when the document is silent: it is not
    a permission and not a prohibition, and a route that rests on it is recorded
    as unclaimed rather than as sanctioned.
    """
    store = catalogue or default_catalogue()
    entry_platform = store.record_for(platform)
    if entry_platform is None:
        return {"platform": None, "state": "unknown", "reason": "platform_unknown",
                "basis": None,
                "sentence": "Unknown: %r is not a platform this build holds a profile for."
                            % (platform,)}
    term = entry_platform["settlement"]["third_party_payment"]
    basis = basis_of(term)
    if term["state"] == UNSTATED:
        sentence = ("Not addressed: %s's terms neither permit nor forbid a researcher paying a "
                    "third party out of a reward, so a route that rests on it stays unclaimed."
                    % entry_platform["label"])
    elif term["state"] == "not_permitted":
        sentence = "Not permitted: %s's terms do not allow it." % entry_platform["label"]
    else:
        sentence = ("%s: %s's terms describe the arrangement, so it is recorded and disclosed "
                    "rather than avoided." % (term["state"].capitalize(), entry_platform["label"]))
    return {"platform": entry_platform["id"], "state": term["state"], "reason": None,
            "basis": basis, "sentence": sentence}
