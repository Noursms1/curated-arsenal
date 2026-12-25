# -*- coding: utf-8 -*-
"""One read of one program's policy, shared by everything that reads it.

Three surfaces read the same policy text today: the pre-scan card (engine.program_brief),
the run gate (engine.program_rules through engine.program_matrix) and the submission
gate (engine.class_filter). A fourth reader - the per-step citation in engine.step_policy -
would be the fourth parse of the same bytes, and four parses of one text are four chances
to disagree about it. This module is the one parse they all stand on.

The rules it keeps, because each one is a way a reading goes wrong:

* One program, one text, one parse. A PolicyRead is built for a program and the text that
  was read for it. Its card and its verdicts are computed once and reused inside that
  object; a second program is a second object, never the first one's answer.
* A verdict is never inherited. There is no module-level cache of "this program allows
  automation": the answer belongs to the text read at the moment of the step.
* A changed policy is re-read, not remembered. `snapshot()` names the version the parse
  stood on - HackerOne's own policy version when this deployment can read one, and the
  SHA-256 of the text otherwise - and `matches()` says whether two reads are the same
  version. A caller that holds an older read compares versions instead of trusting it.
* No text is no answer. A program whose policy could not be read produces a card that
  says so and a verdict of "unknown", never "allowed".

Nothing here fetches. The text arrives from the caller - the scope lookup that already
fetched it - so this module adds no request of its own and cannot cost a second read.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from . import contract, program_brief, program_matrix, program_rules

READER = "policy_read/1"

# What the snapshot says the version came from. `policy_version` is HackerOne's own
# record of the policy's revisions; `sha256` is this app's hash of the text, which is
# all a deployment without that endpoint can say, and still changes when the text does.
VERSION_POLICY = "hackerone_policy_version"
VERSION_HASH = "sha256"

# The section of the pre-scan card each policy question is answered from.
QUESTION_SECTION = {
    "automated_testing": "automated_scanning",
    "request_rate": "request_rate",
    "testing_window": "testing_window",
    "required_identification": "required_identification",
}


class PolicyReadError(RuntimeError):
    """A read was asked to answer for a program it was not built for."""


def _iso(moment: Any = None) -> str:
    return contract.isoformat(moment or contract.utc_now())


def version_of(text: Optional[str], versions: Optional[Sequence[Dict[str, Any]]] = None
               ) -> Dict[str, Any]:
    """The version this parse stands on: the platform's, or the text's hash.

    HackerOne lists a program's policy versions newest first, each with a created_at.
    When the caller has that list, the newest entry names the version formally, so a
    step can ask "is this the version I read" without re-hashing anything. Without the
    list the hash of the text answers the same question: the hash changes exactly when
    the bytes do, so a changed policy still cannot be served from an older reading.
    """
    newest = None
    for entry in versions or ():
        if isinstance(entry, dict) and (entry.get("id") or entry.get("created_at")):
            newest = entry
            break
    if newest is not None:
        return {
            "kind": VERSION_POLICY,
            "id": str(newest.get("id") or "") or None,
            "created_at": newest.get("created_at"),
            "sha256": _hash(text),
        }
    return {"kind": VERSION_HASH, "id": None, "created_at": None, "sha256": _hash(text)}


def drift(stored: Optional[Dict[str, Any]], current: Optional[Dict[str, Any]]
          ) -> Dict[str, Any]:
    """Whether a verdict computed against one policy version still stands.

    The platform's version list is the formal signal: a new version id, or the same id
    with a moved `created_at`, means the policy moved and the reading is stale. Where
    the deployment cannot read that list, the version is the text's hash, which changes
    exactly when the bytes do. Either way the answer is the same shape, so a caller does
    not have to know which signal it is standing on.

    A stored version that names neither an id nor a hash is not evidence that nothing
    changed: it is a version this app cannot compare, and it reads stale.
    """
    left = stored or {}
    right = current or {}
    if not left or not right:
        return {"stale": True, "reason": "no version to compare",
                "stored": left or None, "current": right or None}
    left_kind = str(left.get("kind") or "")
    right_kind = str(right.get("kind") or "")
    if left_kind == VERSION_POLICY and right_kind == VERSION_POLICY:
        if str(left.get("id") or "") != str(right.get("id") or ""):
            return {"stale": True, "reason": "a new policy version",
                    "stored": left, "current": right}
        if str(left.get("created_at") or "") != str(right.get("created_at") or ""):
            return {"stale": True, "reason": "the same version with a moved created_at",
                    "stored": left, "current": right}
        return {"stale": False, "reason": None, "stored": left, "current": right}
    left_hash = str(left.get("sha256") or "")
    right_hash = str(right.get("sha256") or "")
    if not left_hash or not right_hash:
        return {"stale": True, "reason": "a version with no id and no hash to compare",
                "stored": left, "current": right}
    if left_hash != right_hash:
        return {"stale": True, "reason": "the policy text changed",
                "stored": left, "current": right}
    return {"stale": False, "reason": None, "stored": left, "current": right}


def _hash(text: Optional[str]) -> Optional[str]:
    from . import program_automation

    return program_automation.policy_hash(text)


def profile_truncation(profile: Optional[Dict[str, Any]]) -> Optional[bool]:
    """Only an explicit boolean from the cached read settles its truncation."""
    source = (profile or {}).get("source")
    value = source.get("truncated") if isinstance(source, dict) else None
    return value if isinstance(value, bool) else None


class PolicyRead:
    """One program's policy, parsed once, answering for that program only."""

    def __init__(
        self,
        *,
        program: Optional[str],
        text: Optional[str],
        instructions: Optional[Sequence[str]] = None,
        source: Optional[str] = None,
        read_at: Any = None,
        versions: Optional[Sequence[Dict[str, Any]]] = None,
        profile: Optional[Dict[str, Any]] = None,
        profiles: Optional[Dict[str, Any]] = None,
        patterns: Optional[Dict[str, Any]] = None,
        rules: Optional[Dict[str, Any]] = None,
        read_ok: bool = True,
        truncated: bool = False,
        allow_attested: bool = False,
    ) -> None:
        self.program = str(program or "").strip() or None
        self.text = text
        self.instructions: List[str] = [str(item) for item in (instructions or ()) if item]
        self.source = source
        self.read_at = _iso(read_at)
        self.versions = list(versions or ())
        self.profile = profile
        self.profiles = profiles
        self.patterns = patterns
        self.rules = rules
        self.read_ok = bool(read_ok)
        # Empty live text says nothing about whether the cached policy was complete.
        self.truncated: Optional[bool] = (
            True if truncated else False if (text or "").strip() else profile_truncation(profile)
        )
        self.allow_attested = bool(allow_attested)
        self._verdicts: Dict[str, Dict[str, Any]] = {}
        self._readings: Dict[str, Dict[str, Any]] = {}
        self._card: Optional[Dict[str, Any]] = None

    # -- what the read stands on -------------------------------------------------

    def version(self) -> Dict[str, Any]:
        return version_of(self.text, self.versions)

    def snapshot(self) -> Dict[str, Any]:
        """What a record cites: which program, which version, read when, from where."""
        version = self.version()
        return {
            "program": self.program,
            "policy_sha256": version.get("sha256"),
            "policy_version": version,
            "read_at": self.read_at,
            "source": self.source,
            "chars": len(self.text or ""),
            "reader": READER,
            "read_ok": self.read_ok,
            "truncated": self.truncated,
        }

    def matches(self, other: Optional[Dict[str, Any]]) -> bool:
        """Whether an older snapshot is this same version of this same program.

        A caller holding an earlier reading asks this before it reuses anything from
        it. Two different programs never match, even when their text is identical:
        the same sentence in two policies is two programs' rules, and the answer
        belongs to the program that was read.
        """
        if not isinstance(other, dict):
            return False
        if str(other.get("program") or "") != str(self.program or ""):
            return False
        mine = self.version()
        theirs = other.get("policy_version") or {}
        if mine.get("kind") == VERSION_POLICY and theirs.get("kind") == VERSION_POLICY:
            return str(mine.get("id") or "") == str(theirs.get("id") or "")
        return (mine.get("sha256") or None) == (theirs.get("sha256") or None)

    # -- the three readings ------------------------------------------------------

    def verdict(self, tool_class: str = program_rules.CLASS_AUTOMATED) -> Dict[str, Any]:
        """The keyword verdict for one class of tool, computed once per class."""
        key = str(tool_class or program_rules.CLASS_AUTOMATED)
        if key not in self._verdicts:
            self._verdicts[key] = self._cut(program_rules.check(
                self.text,
                self.instructions,
                key,
                rules=self.rules,
                profile=self.profile,
                handle=self.program,
                allow_attested=self.allow_attested,
            ))
        return self._verdicts[key]

    def _cut(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """A cut policy cannot clear a run, even under conditions found in the prefix.

        Check the gate status, not the automation reading's value: a `restricted`
        reading attached to a `blocked` verdict is prohibitory and still stands.
        """
        status = result.get("status")
        if not self.truncated or status not in ("allowed", "restricted"):
            return result
        reading = dict(result.get("automation_reading") or {})
        if status == "restricted":
            finding = "The part that was read stated conditions for the run"
        elif reading.get("permission_quote"):
            finding = "The part that was read explicitly permits the run"
        else:
            finding = "The part that was read indicated that the run could be allowed"
        message = (f"{finding}, but it cannot clear the run because the rest of the "
                   "policy was not read: the text reached the reader's character cap.")
        reading.update(value="unstated", state=program_matrix.STATE_COULD_NOT_TELL,
                       truncated=True, reason=message)
        return dict(result, status="unknown", reason="policy_truncated", message=message,
                    automation_reading=reading)

    def reading(self, tool_class: str = program_rules.CLASS_AUTOMATED) -> Dict[str, Any]:
        """The automation reading for one class: restricted, manual, allowed or unstated."""
        key = str(tool_class or program_rules.CLASS_AUTOMATED)
        if key not in self._readings:
            self._readings[key] = program_matrix.automation_reading(
                self.text, self.verdict(key), handle=self.program)
        return self._readings[key]

    def card(self) -> Dict[str, Any]:
        """The pre-scan card, built once from this read's text and profile."""
        if self._card is None:
            self._card = program_brief.build(
                self.text,
                self.instructions,
                read_ok=self.read_ok,
                truncated=self.truncated,
                patterns=self.patterns,
                rules=self.rules,
                handle=self.program,
                profile=self.profile,
                profiles=self.profiles,
                # The card's own gate line comes from the verdict this read already
                # computed, so one text is parsed once for the card and the gate.
                verdict=self.verdict(program_rules.CLASS_AUTOMATED),
            )
        return self._card

    def item(self, question: str) -> Optional[Dict[str, Any]]:
        section = QUESTION_SECTION.get(str(question or ""))
        if not section:
            return None
        for item in self.card().get("items") or ():
            if isinstance(item, dict) and item.get("id") == section:
                return item
        return None

    def requirement(self) -> Optional[str]:
        """The policy's own sentence about validating automated output, when it has one."""
        item = self.item("automated_testing") or {}
        if item.get("state") == "needs_validation":
            return item.get("quote")
        return None

    def step(self, step: Dict[str, Any],
             inputs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """The per-step citation, from this read and no other. See engine.step_policy."""
        from . import step_policy

        return step_policy.read(self, step, inputs=inputs)


def from_scope(scope: Any, program: Optional[str] = None, **kwargs: Any) -> PolicyRead:
    """A read of the policy the scope lookup already fetched for this program."""
    handle = program or getattr(scope, "program", None)
    policy = getattr(scope, "policy", None)
    instructions = getattr(scope, "instructions", None)
    profile = getattr(scope, "profile", None)
    if profile is None and handle:
        from . import program_profiles

        profile = program_profiles.get_profile(handle)
    return PolicyRead(
        program=handle,
        text=policy,
        instructions=instructions,
        profile=profile,
        **kwargs,
    )
