"""Deciding, one declaration at a time, whether the chain may fetch a host.

The recon chain discovers hosts and then fetches them. Discovery is not
authorisation, so the child does not fetch what it finds: it declares the host,
with the seed or source that produced it, and the parent answers that one
declaration against the program's scope. The wildcard reading lives here because
this is the authoriser, not the matcher: `engine/net_guard.py` keeps answering
"is this host this entry" exactly, and `engine/scope.py`'s `matches` is what
knows that `*.example.com` covers a host one label below it.

Three properties, each one a thing a later caller could quietly undo:

- **A declaration carries the host and the seed and nothing else.** A child that
  can ask for anything in one message can be talked into asking for the wrong
  thing by whatever it fetched, so unknown keys are refused rather than ignored.
- **Every answer is decided again.** Nothing is cached: two declarations of the
  same host are two decisions, because a child holding a standing yes is the
  same defect as a standing grant.
- **The exchange is bounded.** A chain can discover thousands of hosts; past the
  cap the answer is a refusal that says the cap was reached, and the run
  finishes with what it has instead of hanging.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from . import asset_ledger
from . import refusal
from .scope import Asset, InvalidTarget, extract_host, matches

DEFAULT_MAX_DECLARATIONS = 500

ALLOWED_KEYS = ("host", "seed")


class DeclarationError(Exception):
    """A declaration that is not one. Never quotes the message it refused."""


def parse_declaration(raw: Any) -> Dict[str, str]:
    """Read one declaration from a decoded JSON value.

    The keys are the contract: host and seed, nothing else. A message with an
    extra key is refused rather than trimmed, because the extra key is the
    beginning of a child asking for something it was not given.
    """
    if not isinstance(raw, dict):
        raise DeclarationError("a declaration is an object with host and seed")
    extra = [k for k in raw if k not in ALLOWED_KEYS]
    if extra:
        raise DeclarationError(
            "a declaration carries only host and seed; it carried %d other key(s)"
            % len(extra))
    host = raw.get("host")
    seed = raw.get("seed")
    if not isinstance(host, str) or not host.strip():
        raise DeclarationError("a declaration needs a host")
    if seed is not None and not isinstance(seed, str):
        raise DeclarationError("a declaration's seed, when given, is a string")
    return {"host": host.strip(), "seed": (seed or "").strip()}


def authority_for(scope: Any, target: str = "",
                  max_declarations: int = DEFAULT_MAX_DECLARATIONS,
                  ledger: Any = None) -> "Authority":
    """An Authority for one chain run, built from the program's scope record.

    The record is whatever the engagement store or the platform returned: an
    object with `assets` and `out_of_scope`, both lists of `engine.scope.Asset`.
    A record that cannot be read is an authority with no assets, which refuses
    every host rather than allowing the ones it could not name.

    The run's own target is added as an exact asset. It is not a widening: the
    gate authorised that host before this run started, and the chain's first
    request is to it. It is added as an asset so the chain's declaration for the
    host it was pointed at is answered from the same place as every other one -
    and an out-of-scope entry still wins over it, because a program that
    excluded the host said so more specifically than the run was pointed at it.
    """
    assets: List[Asset] = list(getattr(scope, "assets", []) or [])
    excluded: List[Asset] = list(getattr(scope, "out_of_scope", []) or [])
    if target:
        try:
            host = extract_host(target)
        except InvalidTarget:
            host = ""
        if host and not any(matches(asset, host) for asset in assets):
            assets = assets + [Asset("exact", host)]
    return Authority(assets=assets, out_of_scope=excluded,
                     max_declarations=max_declarations,
                     program=getattr(scope, "program", None),
                     ledger=ledger)


class Authority:
    """The program's scope, answering declarations one at a time."""

    def __init__(self, assets: Iterable[Asset], out_of_scope: Iterable[Asset] = (),
                 max_declarations: int = DEFAULT_MAX_DECLARATIONS,
                 program: Optional[str] = None, ledger: Any = None):
        self.assets: List[Asset] = list(assets or [])
        self.out_of_scope: List[Asset] = list(out_of_scope or ())
        self.max_declarations = int(max_declarations)
        self.declarations = 0
        self.decisions: List[Dict[str, Any]] = []
        # The program this scope belongs to, and the store its rows go in. The
        # store is resolved on the first write rather than here, so an authority
        # built by a test that never answers a declaration touches no store.
        self.program = str(program or "").strip() or None
        self.ledger_store = ledger
        self.ledger_error: Optional[str] = None
        self.rows_written = 0
        self.rows_unwritten = 0

    def _record(self, decision: Dict[str, Any]) -> Dict[str, Any]:
        self.declarations += 1
        decision = self._write(decision)
        self.decisions.append(decision)
        return decision

    def _write(self, decision: Dict[str, Any]) -> Dict[str, Any]:
        """The ledger row, written before the answer reaches the child.

        The child cannot make its request until this answer is on the pipe, so a
        row written here is written before the step it authorises.

        A refusal or a `not_decided` row that could not be written leaves the
        answer standing, because the answer does not depend on the record of it:
        the failure is kept on `ledger_error` and the run carries on. An allow is
        different. The row is the evidence that this host was decided before the
        step, so an allow whose row could not be written is answered as a refusal
        naming the ledger, and no request is made - the alternative is a run whose
        ledger is complete-looking and missing exactly the hosts that went out.
        """
        host = decision.get("host")
        if not host:
            return decision
        if not self.program:
            self.ledger_error = "no program on this scope, so no ledger row was written"
            return decision
        try:
            if self.ledger_store is None:
                self.ledger_store = asset_ledger.store_from_env()
            seed = decision.get("seed")
            asset_ledger.record(
                self.ledger_store, self.program, host,
                sources=[seed] if seed else [],
                verdict=(asset_ledger.ALLOWED if decision.get("allowed")
                         else asset_ledger.REFUSED),
                sentence=decision.get("sentence"),
                reason=decision.get("reason"),
            )
            self.rows_written += 1
            return decision
        except Exception as exc:  # noqa: BLE001 - the record must not stop the run
            self.ledger_error = "%s: %s" % (type(exc).__name__, str(exc)[:160])
            if not decision.get("allowed"):
                return decision
            self.rows_unwritten += 1
            return {
                "host": host,
                "seed": decision.get("seed"),
                "allowed": False,
                "party": refusal.PROGRAM_SCOPE,
                "reason": "ledger_unavailable",
                "sentence": (
                    "%s refused %r: the asset ledger could not record the decision, and a "
                    "host is not authorised without that record, so no request was made"
                    % (refusal.PARTY_LABELS[refusal.PROGRAM_SCOPE], host)),
            }

    def decide(self, host: str, seed: str = "") -> Dict[str, Any]:
        """Answer one declaration. Every call decides again; nothing is cached."""
        if self.declarations >= self.max_declarations:
            sentence = (
                "%s refused %r: this run reached its cap of %d host declarations, so "
                "no further host was authorised and the run finished with the hosts it "
                "already had"
                % (refusal.PARTY_LABELS[refusal.PROGRAM_SCOPE], host, self.max_declarations))
            return self._record({"host": host, "seed": seed, "allowed": False,
                                 "party": refusal.PROGRAM_SCOPE, "sentence": sentence,
                                 "reason": "declaration_cap_reached"})
        # Out of scope wins over any wildcard, and it is checked first because a
        # program that excludes a host has said so more specifically than a
        # wildcard said yes.
        for asset in self.out_of_scope:
            if matches(asset, host):
                sentence = (
                    "%s refused %r: the program excludes it, so no request was made"
                    % (refusal.PARTY_LABELS[refusal.PROGRAM_SCOPE], host))
                return self._record({"host": host, "seed": seed, "allowed": False,
                                     "party": refusal.PROGRAM_SCOPE, "sentence": sentence,
                                     "reason": "out_of_scope_entry"})
        for asset in self.assets:
            if matches(asset, host):
                return self._record({"host": host, "seed": seed, "allowed": True,
                                     "party": refusal.PROGRAM_SCOPE})
        sentence = (
            "%s does not cover %r: the chain discovered it, and discovery is not "
            "authorisation, so no request was made"
            % (refusal.PARTY_LABELS[refusal.PROGRAM_SCOPE], host))
        return self._record({"host": host, "seed": seed, "allowed": False,
                             "party": refusal.PROGRAM_SCOPE, "sentence": sentence,
                             "reason": "not_in_program_scope"})

    def answer_line(self, raw: Any) -> Dict[str, Any]:
        """The protocol's one entry point: a decoded declaration in, an answer out."""
        try:
            declaration = parse_declaration(raw)
        except DeclarationError as exc:
            return self._record({"host": None, "seed": None, "allowed": False,
                                 "party": refusal.PROGRAM_SCOPE,
                                 "sentence": str(exc),
                                 "reason": "malformed_declaration"})
        return self.decide(declaration["host"], declaration["seed"])

    @property
    def allowed_hosts(self) -> List[str]:
        seen: List[str] = []
        for decision in self.decisions:
            if decision.get("allowed") and decision.get("host") not in seen:
                seen.append(decision["host"])
        return seen

    @property
    def refused(self) -> List[Dict[str, Any]]:
        return [d for d in self.decisions if not d.get("allowed")]
