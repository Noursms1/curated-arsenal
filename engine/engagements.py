# -*- coding: utf-8 -*-
"""Per-engagement scope store: one scope file per HackerOne program.

An engagement is a program whose scope was stored once, either pasted in by
the owner or pulled from the HackerOne API with a token (engine.hackerone).
Every scan names a program; the target must match an entry stored for that
program, or the scan is refused before a tool starts.

Layout: one committed JSON file per program under data/engagements/. Program
scopes are public information, so the file lives in the repository and the
deployment needs no writable store. The file name is the program handle.

Who may use them: every caller. An engagement is a committed, public record of a
program's published scope, not a private note, so a key does not own the engagement
it wrote: any caller with a valid key can run against a stored program, and the run
records the program, the entry and the engagement it stood on. That is a deliberate
decision rather than an omission. If a future program needs a scope that is not
public - a private engagement, a per-researcher invitation - it does not belong in
this directory and needs its own store keyed by caller.

The server only reads these files. `scripts/sync_scope.py` writes one from the
HackerOne API on your machine, and you commit it.

    {
      "program": "example-program",
      "program_name": "Example Program",
      "program_url": "https://hackerone.com/example-program",
      "source": "manual",                  # manual | hackerone_api
      "stored_at": "2026-12-15T18:00:00.000Z",
      "rate_limit_per_minute": 4,
      "assets": [
        {"type": "exact", "value": "api.example.com"},
        {"type": "wildcard", "value": "*.example.com"}
      ],
      "out_of_scope": [{"type": "exact", "value": "blog.example.com"}]
    }

"""
from __future__ import annotations
from engine.refusal import PROGRAM_SCOPE

import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from . import contract
from .hackerone_api import (
    asset_count,
    counts_arithmetic,
    describe_counts,
    unmatchable_asset_for,
)
from .scope import (
    Asset,
    Authorization,
    DEFAULT_RATE_LIMIT,
    ScopeDenied,
    ScopeError,
    extract_host,
    first_match,
    matches,
    parse_asset,
    parse_assets,
)

DEFAULT_ENGAGEMENTS_DIR = os.path.join("data", "engagements")
PROGRAM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
HACKERONE_HOSTS = ("hackerone.com", "www.hackerone.com")


# What a scope verified against each platform is recorded as. The audit trail is
# what a program would be shown if it asked how a scan was authorised, so the
# platform that answered is named rather than assumed to be the first one.
PLATFORMS: Dict[str, Dict[str, str]] = {
    "hackerone": {
        "label": "HackerOne",
        "api": "hackerone_api",
        "host": "api.hackerone.com",
        "verification": "verified_hackerone",
        "reason": "hackerone",
    },
    "intigriti": {
        "label": "Intigriti",
        "api": "intigriti_api",
        "host": "api.intigriti.com",
        "verification": "verified_intigriti",
        "reason": "intigriti",
    },
}


def platform_of(source: Any) -> Dict[str, str]:
    """The record fields for one program source, defaulting to HackerOne."""
    key = str(source or "").strip().lower() or "hackerone"
    return PLATFORMS.get(key, PLATFORMS["hackerone"])


def _hackerone_reason(exc: BaseException, message: str, source: Any = "hackerone") -> str:
    """Which platform failure this is, and which platform it came from."""
    platform = platform_of(source)
    prefix = platform["reason"]
    try:
        from .intigriti_api import IntigritiCredentialsRejected
    except Exception:  # pragma: no cover - the module ships with the app
        IntigritiCredentialsRejected = None  # type: ignore[assignment]
    if IntigritiCredentialsRejected is not None and isinstance(
        exc, IntigritiCredentialsRejected
    ):
        return "intigriti_credentials_rejected"
    try:
        from .hackerone_api import HackerOneCredentialsRejected
    except Exception:  # pragma: no cover - the module ships with the app
        HackerOneCredentialsRejected = None  # type: ignore[assignment]
    if HackerOneCredentialsRejected is not None and isinstance(
        exc, HackerOneCredentialsRejected
    ):
        return "hackerone_credentials_rejected"
    lowered = message.lower()
    if "credential" in lowered and "reject" in lowered:
        return prefix + "_credentials_rejected"
    return prefix + "_unavailable"


class EngagementError(Exception):
    """A malformed engagement record or program identifier."""


def normalise_program(raw: Any) -> str:
    """'Example-Program' or 'https://hackerone.com/example-program' -> handle."""
    if not isinstance(raw, str):
        raise EngagementError("program must be a string")
    value = raw.strip()
    if not value:
        raise EngagementError("program is required")
    if "://" in value or value.startswith("hackerone.com/"):
        url = value if "://" in value else "https://" + value
        parts = urlsplit(url)
        if parts.hostname not in HACKERONE_HOSTS:
            raise EngagementError("program URL must be on hackerone.com")
        segments = [segment for segment in parts.path.split("/") if segment]
        if not segments:
            raise EngagementError("program URL has no handle")
        value = segments[0]
    value = value.strip().lower().strip("/")
    if value.startswith("@"):
        value = value[1:]
    if not PROGRAM_RE.match(value):
        raise EngagementError(
            "program handle may contain only letters, digits, dot, dash and underscore"
        )
    return value


@dataclass
class Engagement:
    program: str
    program_name: str = ""
    program_url: Optional[str] = None
    source: str = "manual"
    stored_at: str = ""
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT
    assets: List[Asset] = field(default_factory=list)
    out_of_scope: List[Asset] = field(default_factory=list)

    def as_record(self) -> Dict[str, Any]:
        return {
            "program": self.program,
            "program_name": self.program_name or self.program,
            "program_url": self.program_url,
            "source": self.source,
            "stored_at": self.stored_at,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "assets": [{"type": a.kind, "value": a.value} for a in self.assets],
            "out_of_scope": [{"type": a.kind, "value": a.value} for a in self.out_of_scope],
        }

    def summary(self) -> Dict[str, Any]:
        """Non-sensitive shape: no asset values."""
        return {
            "program": self.program,
            "program_name": self.program_name,
            "program_url": self.program_url,
            "source": self.source,
            "stored_at": self.stored_at,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "asset_count": len(self.assets),
            "out_of_scope_count": len(self.out_of_scope),
        }

    @classmethod
    def from_record(cls, record: Dict[str, Any]) -> "Engagement":
        if not isinstance(record, dict):
            raise EngagementError("engagement must be a JSON object")
        program = normalise_program(record.get("program"))
        rate = record.get("rate_limit_per_minute", DEFAULT_RATE_LIMIT)
        try:
            rate = int(rate)
        except (TypeError, ValueError):
            raise EngagementError("rate_limit_per_minute must be an integer")
        if rate < 1:
            raise EngagementError("rate_limit_per_minute must be at least 1")
        assets = parse_assets(record.get("assets"))
        if not assets:
            raise EngagementError("engagement has no in-scope assets")
        return cls(
            program=program,
            program_name=str(record.get("program_name") or program),
            program_url=record.get("program_url"),
            source=str(record.get("source") or "manual"),
            stored_at=str(record.get("stored_at") or ""),
            rate_limit_per_minute=rate,
            assets=assets,
            out_of_scope=parse_assets(record.get("out_of_scope")),
        )


# The tool that reads an asset type a hostname scan cannot reach, and what it
# actually reads, so a refusal points at the right page instead of leaving the
# reader with "not in scope".
ASSET_TOOLS = {
    "GOOGLE_PLAY_APP_ID": (
        "android_manifest_audit",
        "reads the merged Android manifest inside an APK or AAB you supply",
    ),
    "APPLE_STORE_APP_ID": (
        "ios_app_plist_audit",
        "reads the main Info.plist inside an iOS IPA you supply",
    ),
}


def _eligibility_words(detail: Dict[str, Any]) -> str:
    words = []
    if detail.get("eligible_for_bounty") is True:
        words.append("bounty eligible")
    elif detail.get("eligible_for_bounty") is False:
        words.append("not bounty eligible")
    if detail.get("eligible_for_submission") is True:
        words.append("submission eligible")
    elif detail.get("eligible_for_submission") is False:
        words.append("not submission eligible")
    if detail.get("max_severity"):
        words.append("max severity %s" % detail["max_severity"])
    return ", ".join(words) or "no eligibility stated"


def _wrong_scan_type_message(
    host: str, program: str, detail: Dict[str, Any], scope: Any = None,
    platform: str = "HackerOne",
) -> str:
    """The target is in scope, as an asset type a hostname scan cannot check.

    Saying "does not match any asset this scan can check" was read, fairly, as
    "out of scope": the target is listed, bounty eligible, and simply not a
    hostname. This says that, quotes the program's own row for it, and names the
    tool that can read it.
    """
    asset_type = str(detail.get("type") or "").upper()
    identifier = detail.get("identifier") or host
    tool_id, reads = ASSET_TOOLS.get(asset_type, (None, None))
    if tool_id:
        pointer = (
            "Our %s %s: /tool/%s. A store id on its own gives it nothing to open, "
            "so nothing here will fetch or scan the app for you."
            % (tool_id, reads, tool_id)
        )
    elif asset_type == "DOWNLOADABLE_EXECUTABLES":
        pointer = (
            "Nothing here reads a downloadable executable: the build tools we ship "
            "read Android manifests, iOS plists and source trees, not a standalone "
            "binary, so no tool in this app can check it."
        )
    else:
        pointer = (
            "No tool in this app reads a %s asset, so none of them can check it."
            % (asset_type.lower() or "asset")
        )
    message = (
        "Target '%s' is in scope for program '%s', with asset type %s ('%s': %s). A "
        "hostname scan cannot check that type, which is why nothing here matched it. %s"
        % (
            host,
            program,
            asset_type.lower() or "an asset",
            identifier,
            _eligibility_words(detail),
            pointer,
        )
    )
    counts = getattr(scope, "counts", None) or {}
    if counts.get("total"):
        arithmetic = counts_arithmetic(counts)
        message += " %s lists %s for this program: %s.%s" % (
            platform,
            asset_count(counts["total"]),
            describe_counts(counts),
            (" That is %s." % arithmetic) if arithmetic else "",
        )
    return message


def _not_in_scope_message(host: str, program: str, scope: Any,
                          platform: str = "HackerOne") -> str:
    """Why a target matched nothing, and how the program's assets break down.

    A program's structured scope mixes asset types: hosts, wildcards and IP
    ranges a scan can match; app store ids, source repositories or hardware it
    cannot; and entries the program lists but does not accept submissions for.
    The three buckets come from one parse (engine.hackerone_api.parse_assets_counted)
    and sum to the number of assets the program card shows, so the arithmetic in
    a refusal is the arithmetic on the card, and no type can appear on both
    sides of the sentence.
    """
    counts = dict(getattr(scope, "counts", None) or {})
    if not counts.get("unmatchable"):
        # A scope built without counts (a stored engagement, an older record):
        # fall back to whatever type breakdown it carries.
        counts["unmatchable"] = dict(getattr(scope, "other_assets", None) or {})
    if "matchable" not in counts:
        counts["matchable"] = len(scope.assets)
    matchable = int(counts.get("matchable") or 0)
    if not counts.get("unmatchable") and not counts.get("excluded"):
        return (
            "Target '%s' matches none of the %d in-scope assets %s returns "
            "for program '%s'." % (host, matchable, platform, program)
        )
    total = counts.get("total")
    if total is None:
        total = matchable + sum(counts["unmatchable"].values()) + int(counts.get("excluded") or 0)
    arithmetic = counts_arithmetic(counts)
    return (
        "Target '%s' does not match any asset this scan can check for program "
        "'%s'. %s lists %s for it: %s.%s"
        % (
            host,
            program,
            platform,
            asset_count(total),
            describe_counts(counts),
            (" That is %s." % arithmetic) if arithmetic else "",
        )
    )


class EngagementStore:
    """Reads and writes one scope file per program."""

    def __init__(self, directory: Optional[str] = None, base_dir: Optional[str] = None):
        base = os.path.abspath(base_dir or os.getcwd())
        configured = directory or DEFAULT_ENGAGEMENTS_DIR
        self.directory = configured if os.path.isabs(configured) else os.path.join(base, configured)
        self._lock = threading.Lock()

    # -- storage ---------------------------------------------------------
    def path_for(self, program: str) -> str:
        handle = normalise_program(program)
        return os.path.join(self.directory, handle + ".json")

    def ensure_directory(self) -> str:
        os.makedirs(self.directory, exist_ok=True)
        return self.directory

    def record(self, program: str) -> Optional[Dict[str, Any]]:
        """The engagement as it was written, including fields the model drops.

        The record carries more than the scope - the automation posture, the
        rate and the headers the program requires - and the policy gate needs
        the posture when no live policy text was fetched. Reading the file is
        the only way to see it, so it is read here rather than guessed.
        """
        try:
            path = self.path_for(normalise_program(program))
        except EngagementError:
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError):
            return None
        return raw if isinstance(raw, dict) else None

    def get(self, program: str) -> Optional[Engagement]:
        try:
            path = self.path_for(program)
        except EngagementError:
            return None
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                record = json.load(handle)
            return Engagement.from_record(record)
        except (OSError, ValueError, ScopeError, EngagementError):
            return None

    def save(self, engagement: Engagement) -> str:
        """Write an engagement atomically. Returns the file path."""
        with self._lock:
            self.ensure_directory()
            path = self.path_for(engagement.program)
            payload = json.dumps(engagement.as_record(), indent=2, ensure_ascii=False) + "\n"
            handle, temporary = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as stream:
                    stream.write(payload)
                os.replace(temporary, path)
            except OSError:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                raise
            return path

    def delete(self, program: str) -> bool:
        try:
            path = self.path_for(program)
        except EngagementError:
            return False
        try:
            os.unlink(path)
            return True
        except OSError:
            return False

    def list(self) -> List[Engagement]:
        if not os.path.isdir(self.directory):
            return []
        found = []
        for name in sorted(os.listdir(self.directory)):
            if not name.endswith(".json"):
                continue
            engagement = self.get(name[:-5])
            if engagement is not None:
                found.append(engagement)
        return found

    def summary(self) -> Dict[str, Any]:
        engagements = self.list()
        return {
            "engagement_count": len(engagements),
            "configured": bool(engagements),
            "programs": [engagement.program for engagement in engagements],
        }

    def counts(self) -> Dict[str, Any]:
        """Counts only, for the public health endpoint: no program handle.

        A program handle and a program's URL name who the owner works with. That
        is not a count, and the public endpoint publishes counts.
        """
        engagements = self.list()
        return {"engagement_count": len(engagements), "configured": bool(engagements)}

    # -- authorisation ---------------------------------------------------
    def authorize(
        self,
        program: str,
        target: str,
        declared_entry: Optional[Any] = None,
        attested_by: Optional[str] = None,
        hackerone: Optional[Any] = None,
        allow_attested: bool = False,
        strict: bool = False,
        tool_class: str = "automated",
        source: str = "",
    ) -> Authorization:
        """Decide whether a target may be scanned under a program.

        Two paths, and the response says which one was taken.

        verified: a scope file is committed for this program, or a live lookup
        for the platform the caller named answered. The target must match one of
        its entries, and if the caller also declared an entry the declaration
        must agree with it.

        attested: no scope file exists for this program. The caller must name
        the in-scope entry it is scanning under, and the target must match that
        declaration. Nothing here can check the program's published policy, so
        the record says attested and names the caller's key label.

        `source` is the platform the caller named, and `hackerone` is the live
        lookup for that platform (the argument keeps its name for every existing
        caller; it is a lookup, not a HackerOne-only one). A request that named a
        platform is answered by that platform or not at all: an Intigriti
        selection is never satisfied by a stored HackerOne engagement, and never
        falls back to a HackerOne lookup. That is the one thing a scope check
        must not do - widen, or answer for a program the caller did not pick.
        """
        try:
            handle = normalise_program(program)
        except EngagementError as exc:
            raise ScopeDenied("invalid_program", str(exc), party=PROGRAM_SCOPE)
        host = extract_host(target)
        platform = platform_of(source)
        live_only = str(source or "").strip().lower() == "intigriti"

        if strict:
            # A caller that selected a program gets that program's scope or
            # nothing. The engagement file is the authorisation record for the
            # program, so a stored scope satisfies this path rather than
            # bypassing it: the target still has to match a stored asset, a
            # stored out-of-scope entry still refuses, and a declaration still
            # has to agree with the stored entry. What is not accepted here is
            # the caller's own declaration standing in for a scope nobody wrote
            # down - that stays on the attested path, and only when allowed.
            #
            # A stored engagement is a HackerOne record, so it cannot answer for
            # an Intigriti program: the same handle on two platforms is two
            # different programs with two different scopes.
            if not live_only:
                engagement = self.get(handle)
                if engagement is not None:
                    return self._authorize_stored(engagement, host, declared_entry)
            if hackerone is None:
                raise ScopeDenied(
                    "program_scope_required",
                    "A program is selected, so its scope has to come from %s for this "
                    "request. Send %s credentials, or clear the program selection to use "
                    "another path." % (platform["label"], platform["label"]), party=PROGRAM_SCOPE,
                )
            return self._authorize_hackerone(
                handle,
                host,
                hackerone,
                strict=True,
                tool_class=tool_class,
                allow_attested=allow_attested,
                attested_by=attested_by,
                source=source,
            )

        if hackerone is not None:
            return self._authorize_hackerone(
                handle,
                host,
                hackerone,
                tool_class=tool_class,
                allow_attested=allow_attested,
                attested_by=attested_by,
                source=source,
            )

        if live_only:
            # Named Intigriti with no Intigriti lookup: there is no other source
            # this request may be answered from.
            raise ScopeDenied(
                "intigriti_credentials_required",
                "This program was named as an Intigriti program, so its scope has to come "
                "from Intigriti for this request. Send an Intigriti personal access token.", party=PROGRAM_SCOPE,
            )

        engagement = self.get(handle)
        if engagement is None:
            if not allow_attested:
                raise ScopeDenied(
                    "hackerone_credentials_required",
                    "No HackerOne credentials were sent and no scope file is stored for "
                    "this program, so the target cannot be checked. Send HackerOne API "
                    "credentials, commit a scope file, or pass allow_attested to accept "
                    "the caller's declaration instead.", party=PROGRAM_SCOPE,
                )
            return self._authorize_attested(handle, host, declared_entry, attested_by)

        return self._authorize_stored(engagement, host, declared_entry)

    def _authorize_stored(
        self,
        engagement: "Engagement",
        host: str,
        declared_entry: Optional[str] = None,
    ) -> Authorization:
        """Match the target against the scope committed for this program."""
        if first_match(engagement.out_of_scope, host) is not None:
            raise ScopeDenied(
                "out_of_scope",
                "Target is explicitly out of scope for this program.", party=PROGRAM_SCOPE,
            )
        asset = first_match(engagement.assets, host)
        if asset is None:
            raise ScopeDenied(
                "not_in_scope",
                "Target does not match any in-scope asset stored for this program.", party=PROGRAM_SCOPE,
            )
        if declared_entry is not None and str(declared_entry).strip():
            declared = parse_asset(declared_entry)
            if not matches(declared, host) or declared.label != asset.label:
                raise ScopeDenied(
                    "declaration_mismatch",
                    "The declared scope entry does not match the scope stored for this program.", party=PROGRAM_SCOPE,
                )
            entry, entry_type = declared.label, declared.kind
        else:
            entry, entry_type = asset.label, asset.kind
        return Authorization(
            program=engagement.program,
            program_name=engagement.program_name,
            scope_entry=entry,
            scope_entry_type=entry_type,
            verification="verified",
            # What authorised this target is the engagement the server holds,
            # not a claim the caller made, so the record says so plainly. What
            # the file itself says about where it came from is kept beside it
            # rather than standing in for the source.
            source="engagement",
            source_detail=engagement.source,
            scope_stored_at=engagement.stored_at,
            verified_against=os.path.basename(self.path_for(engagement.program)),
            rate_limit_per_minute=engagement.rate_limit_per_minute,
        )

    def _authorize_hackerone(
        self,
        program: str,
        host: str,
        hackerone: Any,
        strict: bool = False,
        tool_class: str = "automated",
        allow_attested: bool = False,
        attested_by: Optional[str] = None,
        source: str = "",
    ) -> Authorization:
        """Match the target against the scope the named platform returns.

        The argument is still called `hackerone` because every caller passed it
        by that name before a second platform existed; what it holds is the live
        lookup for the platform the caller named, and the record says which one
        answered.
        """
        platform = platform_of(source)
        label = platform["label"]
        try:
            scope = hackerone(program)
        except Exception as exc:  # the platform's own error, or anything the lookup raises
            message = str(exc) or "%s could not confirm the scope for this program." % label
            raise ScopeDenied(_hackerone_reason(exc, message, source), message, party=PROGRAM_SCOPE)
        excluded = first_match(scope.out_of_scope, host)
        if excluded is not None:
            detail = scope.detail_for(excluded.label) if hasattr(scope, "detail_for") else {}
            raise ScopeDenied(
                "out_of_scope",
                "Target '%s' is out of scope for program '%s': asset '%s' (%s) is "
                "listed out of scope."
                % (
                    host,
                    program,
                    detail.get("identifier") or excluded.label,
                    detail.get("type") or excluded.kind,
                ), party=PROGRAM_SCOPE,
            )
        asset = first_match(scope.assets, host)
        if asset is None:
            # The program may list this exact target as a type a hostname scan
            # cannot check. That is in scope, and saying otherwise misleads the
            # caller about the program's own scope.
            unmatchable = unmatchable_asset_for(scope, host)
            if unmatchable:
                raise ScopeDenied(
                    "in_scope_wrong_scan_type",
                    _wrong_scan_type_message(host, program, unmatchable, scope, label), party=PROGRAM_SCOPE,
                )
            raise ScopeDenied(
                "not_in_scope", _not_in_scope_message(host, program, scope, label), party=PROGRAM_SCOPE
            )
        detail = scope.detail_for(asset.label) if hasattr(scope, "detail_for") else {}

        # The program's own rules decide whether this kind of tool may run at
        # all. Checked after the target, before anything starts.
        #
        # The profile travels with the scope when the source publishes its rules
        # as fields (Intigriti), and it is passed here rather than looked up by
        # handle: a structured rule the program set itself - a zero rate, a
        # header the run cannot form - has to be able to refuse, and a keyword
        # rule over friendly prose would not. HackerOne scopes carry no profile,
        # so nothing changes for them: the keyword rules and the stored profile
        # decide exactly as before.
        from . import program_rules

        rules = program_rules.check(
            getattr(scope, "policy", None),
            getattr(scope, "instructions", None),
            tool_class,
            profile=getattr(scope, "profile", None),
            handle=getattr(scope, "program", None),
            allow_attested=allow_attested,
        )
        if rules["status"] == "blocked":
            raise ScopeDenied("program_rule_forbidden", rules["message"], party=PROGRAM_SCOPE)
        if rules["status"] == "unknown":
            # The refusal carries the reading's own words when there are any: a
            # policy that was read and is silent about automation is a different
            # fact from a program that published no text, and the sentence the
            # caller sees has to say which one it was.
            # Only a reading of text this run had can replace the sentence: when
            # there was no text at all, the reader's own words say that, and the
            # caller is told the rule could not be checked rather than that a
            # policy was read and was silent.
            read_and_silent = str(rules.get("reason") or "").startswith("policy_")
            detail = rules.get("message") if read_and_silent else None
            raise ScopeDenied(
                # The code says which failure this is. "program_rules_unavailable"
                # named a different one: the policy was read and it was silent, so
                # the caller was told the rules were unavailable when they had
                # just been read. Silence has its own word.
                "program_policy_silent" if read_and_silent else "program_rules_unavailable",
                detail
                or ("This program published no rule text, so whether an automated tool is "
                    "allowed could not be checked. Nothing was run."), party=PROGRAM_SCOPE,
            )

        return Authorization(
            program=program,
            program_name=getattr(scope, "program_name", "") or program,
            scope_entry=asset.label,
            scope_entry_type=asset.kind,
            verification=platform["verification"],
            source=platform["api"],
            scope_stored_at=scope.fetched_at,
            verified_against=platform["host"],
            scope_mode="program" if strict else None,
            # The scope is verified against the platform; the program's rule
            # posture may still be a last-known one, and a run under it is
            # attested.
            rule_attestation=rules.get("attestation_note") if rules.get("attested") else None,
            attested_by=attested_by if rules.get("attested") else None,
            asset={
                "identifier": detail.get("identifier") or asset.label,
                "type": detail.get("type") or asset.kind,
                "eligible_for_bounty": detail.get("eligible_for_bounty"),
                "eligible_for_submission": detail.get("eligible_for_submission"),
                "max_severity": detail.get("max_severity"),
            },
            rate_limit_per_minute=DEFAULT_RATE_LIMIT,
        )

    def _authorize_attested(
        self,
        program: str,
        host: str,
        declared_entry: Optional[Any],
        attested_by: Optional[str],
    ) -> Authorization:
        if declared_entry is None or not str(declared_entry).strip():
            raise ScopeDenied(
                "scope_entry_required",
                "No scope file is stored for this program, so the request must name "
                "the in-scope entry it is scanning under (scope_entry).", party=PROGRAM_SCOPE,
            )
        try:
            declared = parse_asset(declared_entry)
        except ScopeError as exc:
            raise ScopeDenied("invalid_scope_entry", str(exc), party=PROGRAM_SCOPE)
        if not matches(declared, host):
            raise ScopeDenied(
                "target_not_in_declared_entry",
                "Target does not match the scope entry declared for this program.", party=PROGRAM_SCOPE,
            )
        return Authorization(
            program=program,
            program_name=program,
            scope_entry=declared.label,
            scope_entry_type=declared.kind,
            verification="attested",
            source="declared",
            scope_stored_at="",
            attested_by=attested_by,
            rate_limit_per_minute=DEFAULT_RATE_LIMIT,
        )


def build_engagement(
    program: Any,
    assets: Any,
    out_of_scope: Any = None,
    program_name: Optional[str] = None,
    program_url: Optional[str] = None,
    rate_limit_per_minute: Any = None,
    source: str = "manual",
    stored_at: Optional[str] = None,
) -> Engagement:
    """Validate a caller-supplied scope into an Engagement."""
    handle = normalise_program(program)
    parsed_assets = parse_assets(assets)
    if not parsed_assets:
        raise EngagementError("assets must list at least one in-scope entry")
    rate = DEFAULT_RATE_LIMIT if rate_limit_per_minute is None else rate_limit_per_minute
    try:
        rate = int(rate)
    except (TypeError, ValueError):
        raise EngagementError("rate_limit_per_minute must be an integer")
    if rate < 1:
        raise EngagementError("rate_limit_per_minute must be at least 1")
    return Engagement(
        program=handle,
        program_name=program_name or handle,
        program_url=program_url,
        source=source,
        stored_at=stored_at or contract.isoformat(contract.utc_now()),
        rate_limit_per_minute=rate,
        assets=parsed_assets,
        out_of_scope=parse_assets(out_of_scope),
    )
