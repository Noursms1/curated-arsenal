# -*- coding: utf-8 -*-
"""The program sources behind one interface: HackerOne and Intigriti.

The app asks one question - "what is this program's scope, and what do its rules
say about automated testing?" - and two platforms can answer it. This module is
the seam: each source returns the same record, so the gate, the pipeline, the
program card and the authorisation path do not branch on which platform a
program lives on.

What each source is authoritative for:

HackerOne   scope, as the account's membership of the program proves it, plus
            the policy as prose. Its rules are read by a person into a profile
            (engine.program_profiles); nothing here changes that path.
Intigriti   scope, as the account's access to the program proves it, plus the
            rules of engagement as fields: the requests-per-second rate the
            program allows, the user agent and header it requires, and whether
            it offers safe harbour.

When a program is on both, the rule is:

* Intigriti wins for the rules, because its rate, headers and safe harbour are
  fields the program set itself rather than a sentence somebody read. A prose
  reading cannot be more current than the field the program maintains.
* Scope is taken from one source only, never merged. Two scopes unioned is a
  wider authorisation than either program published, and widening an
  authorisation is the one thing a scope check must never do.
* Which source answered, and what the other one said, both travel in the
  record. A disagreement is reported, not resolved by picking the wider answer.

The HackerOne path keeps its existing behaviour: a program with no Intigriti
counterpart resolves exactly as it did before this module existed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import hackerone_api, intigriti_api, intigriti_profile, program_profiles


@dataclass
class SourceProgram:
    """One program as any source answers it."""

    source: str
    program_id: str
    handle: str
    name: str
    scope: Any = None
    profile: Optional[Dict[str, Any]] = None
    rate_per_second: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    # What the other source said about the same program, when it had it too.
    also_on: List[Dict[str, Any]] = field(default_factory=list)

    def as_summary(self) -> Dict[str, Any]:
        scope = self.scope
        return {
            "source": self.source,
            "program_id": self.program_id,
            "handle": self.handle,
            "name": self.name,
            "asset_count": len(getattr(scope, "assets", []) or []),
            "rate_per_second": self.rate_per_second,
            "headers": sorted(self.headers),
            "has_profile": self.profile is not None,
            "also_on": list(self.also_on),
            "notes": list(self.notes),
        }


class ProgramSource:
    """What a program source has to be able to do."""

    id = ""
    label = ""
    credential_headers: Tuple[str, ...] = ()

    def configured(self, credentials: Optional[Dict[str, Any]]) -> bool:
        raise NotImplementedError

    def list_programs(self, credentials: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    def load(self, reference: str, credentials: Dict[str, Any]) -> SourceProgram:
        raise NotImplementedError


class HackerOneSource(ProgramSource):
    """HackerOne, unchanged: the scope lookup this app was built on."""

    id = "hackerone"
    label = "HackerOne"
    credential_headers = (hackerone_api.USERNAME_HEADER, hackerone_api.TOKEN_HEADER)

    def configured(self, credentials: Optional[Dict[str, Any]]) -> bool:
        credentials = credentials or {}
        return hackerone_api.credentials_present(
            credentials.get("username"), credentials.get("token")
        )

    def list_programs(self, credentials: Dict[str, Any]) -> Dict[str, Any]:
        return hackerone_api.fetch_programs(credentials["username"], credentials["token"])

    def load(self, reference: str, credentials: Dict[str, Any]) -> SourceProgram:
        scope = hackerone_api.fetch_program_scope(
            reference, credentials["username"], credentials["token"]
        )
        handle = str(getattr(scope, "program", "") or reference)
        profile = program_profiles.get_profile(handle)
        notes: List[str] = []
        if profile is None:
            notes.append(
                "No profile has been read for this HackerOne program, so its rules are read "
                "from the policy text by the keyword rules."
            )
        return SourceProgram(
            source=self.id,
            program_id=handle,
            handle=handle,
            name=str(getattr(scope, "program", "") or handle),
            scope=scope,
            profile=profile,
            rate_per_second=None,
            headers={},
            notes=notes,
        )


class IntigritiSource(ProgramSource):
    """Intigriti: scope and rules of engagement as fields."""

    id = "intigriti"
    label = "Intigriti"
    credential_headers = (intigriti_api.PAT_HEADER, intigriti_api.USERNAME_HEADER)

    def configured(self, credentials: Optional[Dict[str, Any]]) -> bool:
        credentials = credentials or {}
        return bool(str(credentials.get("pat") or "").strip())

    def list_programs(self, credentials: Dict[str, Any]) -> Dict[str, Any]:
        return intigriti_api.fetch_programs(credentials["pat"])

    def load(self, reference: str, credentials: Dict[str, Any]) -> SourceProgram:
        pat = credentials["pat"]
        username = str(credentials.get("username") or "").strip() or None
        program = intigriti_api.fetch_program(reference, pat)
        scope = intigriti_api.scope_from(program)
        profile = intigriti_profile.build_profile(program, username=username)
        headers, problems = intigriti_profile.headers_of(profile)
        notes: List[str] = []
        if problems:
            notes.extend(problems)
        if program.rules is None:
            notes.append(
                "This program publishes no rules of engagement, so its profile carries no "
                "automation posture and the keyword rules decide."
            )
        return SourceProgram(
            source=self.id,
            program_id=program.program_id or reference,
            handle=program.handle or program.program_id or reference,
            name=program.name or program.handle or reference,
            scope=scope,
            profile=profile,
            rate_per_second=intigriti_profile.rate_per_second(profile),
            headers=headers,
            notes=notes,
        )


SOURCES: Dict[str, ProgramSource] = {
    HackerOneSource.id: HackerOneSource(),
    IntigritiSource.id: IntigritiSource(),
}

# The order a program with no source named is resolved in. Intigriti comes
# first because its rules are fields rather than prose; when it cannot answer,
# HackerOne does, which is the path every existing program already took.
DEFAULT_ORDER = (IntigritiSource.id, HackerOneSource.id)

PRECEDENCE = (
    "When a program is available on both platforms, Intigriti's rules of engagement win: "
    "its rate, required headers and safe harbour are fields the program sets itself, "
    "while HackerOne's are prose somebody read. Scope is taken from one source only and "
    "never merged, because a union of two scopes authorises more than either program "
    "published."
)


def credentials_for(source_id: str, *, hackerone: Any = None, intigriti: Any = None) -> Dict[str, Any]:
    """The credential dict for one source, from the values a caller holds."""
    if source_id == HackerOneSource.id:
        username, token = (hackerone or (None, None))
        return {"username": username, "token": token}
    if source_id == IntigritiSource.id:
        pat, username = (intigriti or (None, None))
        return {"pat": pat, "username": username}
    return {}


def resolve(
    reference: str,
    *,
    hackerone: Any = None,
    intigriti: Any = None,
    prefer: Optional[str] = None,
    sources: Optional[Dict[str, ProgramSource]] = None,
) -> SourceProgram:
    """Load one program from whichever source can answer, and say who did.

    `hackerone` is (username, token) and `intigriti` is (pat, username). `prefer`
    names a source to try first, which is how a caller who knows where the
    program lives skips the other one. Without it the order is DEFAULT_ORDER.

    A source that cannot answer is reported in the notes of the one that did,
    and when both answer the loser's summary is kept in `also_on` so a
    disagreement between two platforms is visible instead of hidden by the pick.
    """
    registry = sources or SOURCES
    wanted = str(reference or "").strip()
    if not wanted:
        raise ValueError("a program id or handle is required")
    order = list(DEFAULT_ORDER)
    if prefer:
        preferred = str(prefer).strip().lower()
        if preferred not in registry:
            raise ValueError("unknown program source %r" % prefer)
        if preferred in order:
            order.remove(preferred)
        order.insert(0, preferred)
    credentials = {
        HackerOneSource.id: credentials_for(HackerOneSource.id, hackerone=hackerone),
        IntigritiSource.id: credentials_for(IntigritiSource.id, intigriti=intigriti),
    }
    ready = [
        registry[source_id]
        for source_id in order
        if source_id in registry and registry[source_id].configured(credentials[source_id])
    ]
    if not ready:
        raise LookupError(
            "No program source is configured. Send HackerOne credentials (%s, %s) or an "
            "Intigriti personal access token (%s)."
            % (
                hackerone_api.USERNAME_HEADER,
                hackerone_api.TOKEN_HEADER,
                intigriti_api.PAT_HEADER,
            )
        )
    failures: List[Tuple[str, str]] = []
    chosen: Optional[SourceProgram] = None
    for source in ready:
        try:
            chosen = source.load(wanted, credentials[source.id])
            break
        except (hackerone_api.HackerOneError, intigriti_api.IntigritiError) as exc:
            failures.append((source.id, str(exc)))
    if chosen is None:
        raise LookupError(
            "No source could load %r: %s"
            % (wanted, "; ".join("%s: %s" % pair for pair in failures) or "nothing answered")
        )
    for source_id, message in failures:
        chosen.notes.append("%s could not answer: %s" % (source_id, message))
    for source in ready:
        if source.id == chosen.source:
            continue
        try:
            other = source.load(wanted, credentials[source.id])
        except (hackerone_api.HackerOneError, intigriti_api.IntigritiError):
            continue
        chosen.also_on.append(
            {
                "source": other.source,
                "name": other.name,
                "asset_count": len(getattr(other.scope, "assets", []) or []),
                "rate_per_second": other.rate_per_second,
                "used": False,
                "why": "scope and rules come from %s: %s" % (chosen.source, PRECEDENCE),
            }
        )
    return chosen
