# -*- coding: utf-8 -*-
"""Every connection a run makes goes to a host the scope named.

A tool that reaches a host the program did not list is the failure this module
exists to stop, and the header question made it visible: a program header on a
redirect out of scope is an identified request to a host we were never allowed
to touch. The runner installs this patch for the run, beside the headers, and it
refuses rather than strips: a request that never leaves is a request that cannot
be misread as testing.

Four rules, and each of them is a test:

  * No scope list, no connection. A run whose scope could not be read is the
    state a misconfigured run starts in, and it must not read as "no limit".
  * Two values are checked: the host the socket went to (self.host) and the host
    the request claims (the Host header). Either one out of scope is a refusal,
    because a check on one of them is walked around by the other.
  * An address is checked as an address. A raw IP, or one inside a private or
    loopback range, is allowed only when the scope names it - a CIDR or an exact
    entry - so a name that resolves inward, or an SSRF-shaped mistake, stops
    here rather than becoming an internal scan.
  * The allowlist for source services (certificate transparency and the like) is
    matched on the normalised host, case-folded, and only as an exact host or an
    explicit dotted suffix. It permits the connection; it never adds a header.

What this does not cover, and says so: a tool that opens a socket itself
(engine.runner documents that it has no egress control), a binary with its own
HTTP client, such as nuclei, whose connections this patch never sees, and a bind
or a UDP send, which are not connects and are never patched. For those the scope
list is the only limit.

What covers the gap, at two levels. `scripts/net_sites.py` is the module-level
check: a module that imports its own client is either in `LISTED` with the reason
it may, or in `KNOWN_UNGUARDED` with a decision row in
`config/net_sites_decisions.json`, and `tests/test_net_sites.py` fails when that
list grows without one. `scripts/tree_inventory.py` is the site-level inventory:
it walks this tree's syntax, writes `docs/NETWORK-SITES.md` from the reviewed
registry in `config/network_sites.json`, and `tests/test_tree_inventory.py` fails
when a syntactic network API site is not registered or a registered row no longer
names one. Both are syntax walks, so neither sees a call built at run time or a
binary outside this tree, and the inventory states those limits where a reader
meets them.
"""
from __future__ import annotations

try:  # the bootstrap imports this module top-level, beside the engine package
    from . import refusal
except ImportError:  # pragma: no cover - the child's own import path
    # The sitecustomize bootstrap puts the engine directory on PYTHONPATH and does
    # `import net_guard`, so there is no parent package to be relative to. A
    # relative-only import raised there, the bootstrap swallowed it, and every
    # child ran with no guard at all - a fail-open that read as a clean install.
    import refusal  # type: ignore

import ipaddress
import json
import os
import socket
import sys
import types
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:  # the engine package, when the app imports it
    from . import hostmatch
except ImportError:  # the tool child imports this module as a top-level module
    import hostmatch  # type: ignore[no-redef]

SCOPE_ENV = "ARSENAL_SCOPE_HOSTS"
# Which list the scope is, so a refusal can name it. The guard knows the entries
# it was given and nothing about where they came from; the installer knows, and
# this is how it says so. A refusal that leaves the reader guessing sends them to
# check the run's targets when the program's scope was what refused.
LIST_ENV = "ARSENAL_SCOPE_LIST"

# The three lists a guard is installed with, named as the reader needs them.
PROGRAM_SCOPE_LIST = refusal.PARTY_LABELS[refusal.PROGRAM_SCOPE]
TARGET_LIST = "this run's target list"
PLAN_LIST = "the plan's scope"
# What the sentence says when the installer named no list. It is deliberately not
# a party: the guard cannot know whose list it holds, and a sentence that guessed
# would be the defect this replaced.
UNNAMED_LIST = "the list this run's guard was given, which its installer did not name"
# Where a child writes the connections it judged, so the run that started it can count
# decisions instead of counting its own calls.
LOG_ENV = "ARSENAL_GUARD_LOG"
# The hosts the run's own plan declares its fixtures reach. Read to name a refusal, never to
# allow one: declaring a target must not widen a scope.
EXPECTED_ENV = "ARSENAL_EXPECTED_HOSTS"
ALLOWLIST_ENV = "ARSENAL_NET_ALLOWLIST"
ALLOWLIST_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "config", "net_allowlist.json")


class OutOfScope(Exception):
    """A connection the run is not allowed to make."""


def normalise(host: Any) -> str:
    """A host as it is compared: lower case, no trailing dot, no brackets, ASCII.

    Read from `engine.hostmatch`, so the guard, the ceiling and the scope check
    normalise a name the same way before asking whether it is in scope.
    """
    return hostmatch.normalise(host)


def split_entry(entry: Any) -> Tuple[str, Optional[int]]:
    """An allowed entry as (host, port), where a port is optional."""
    return hostmatch.split_entry(entry)


def parse_entries(raw: Any) -> List[str]:
    """The scope list as the run received it: a JSON list, or nothing."""
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw if str(item or "").strip()]
    text = str(raw or "").strip()
    if not text:
        return []
    try:
        loaded = json.loads(text)
    except ValueError:
        return []
    if isinstance(loaded, dict):
        loaded = loaded.get("hosts") or []
    if not isinstance(loaded, (list, tuple)):
        return []
    return [str(item) for item in loaded if str(item or "").strip()]


def load_allowlist(path: Optional[str] = None) -> List[str]:
    """The named source services a run may always reach, from config."""
    target = path or ALLOWLIST_PATH
    try:
        with open(target, "r", encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError):
        return []
    hosts = document.get("hosts") if isinstance(document, dict) else document
    if not isinstance(hosts, (list, tuple)):
        return []
    return [normalise(item) for item in hosts if str(item or "").strip()]


def _matches_allowlist(host: str, allowlist: Sequence[str]) -> bool:
    """Exact host, or an explicit dotted suffix. Never a bare substring."""
    name = normalise(host)
    for entry in allowlist:
        if not entry:
            continue
        if name == entry:
            return True
        if entry.startswith(".") and name.endswith(entry):
            return True
    return False


# Ranges that are never a bug-bounty target. A name that resolves into one of
# these is the SSRF-shaped path: the scope lists the name, the network it reaches
# is internal, and the scope was never authorization for that.
INWARD_NETWORKS = tuple(
    ipaddress.ip_network(block) for block in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "::1/128", "fc00::/7", "fe80::/10",
    )
)


def _is_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def resolves_inward(host: str) -> bool:
    """Whether this name resolves into a range a run must never reach.

    A name that does not resolve is not inward: the connection fails on its own,
    and treating an unreadable DNS answer as a refusal would make the guard
    depend on a resolver being reachable.
    """
    try:
        answers = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    for answer in answers:
        address = answer[4][0] if len(answer) > 4 else ""
        try:
            parsed = ipaddress.ip_address(str(address).split("%")[0])
        except ValueError:
            continue
        if any(parsed in network for network in INWARD_NETWORKS):
            return True
    return False


def _in_scope(host: str, port: Optional[int], entries: Sequence[str]) -> bool:
    """Whether this host (and port, when the entry names one) is in scope.

    The rule is `engine.hostmatch`'s, which is also the rule the scope check that
    admitted the run applies and the rule the pipeline uses to decide which hosts a
    check may name. It reads an exact name, a wildcard zone (`*.example.com`, at least
    one extra label, the apex not covered) and a network for a literal address. A name
    that resolves into an approved network is not permission: the resolution can change
    between this check and the connection.
    """
    return hostmatch.matches_any(entries, host, port)


# A run with no scope has three exits, and they are consulted in this order:
# a program target first, so a name that appears in two lists resolves as the
# stricter one and is refused. The allowlist permits a discovery source; it does
# not identify it. Localhost is not a licence either: it passes only when the run
# says in so many words that it was authorised for it.
PROGRAM_TARGET = "program_target"
DISCOVERY_SOURCE = "discovery_source"
LOCALHOST_AUTHORISED = "localhost_authorised"
NOT_ALLOWED = "not_allowed"

LOCAL_AUTHORISED_ENV = "ARSENAL_LOCALHOST_AUTHORISED"

# Why a refusal happened, in the guard's own record. Two refusals a reader must never
# confuse: the plan's own declared target turning out not to be in the plan's own scope,
# where the plan disagrees with itself and a person can settle which side is right; and an
# attempt to reach a host the plan never named, where the attempt happened and no decision
# taken afterwards makes it authorised.
UNDECLARED_TARGET = "intended_target_not_declared"
OUTSIDE_APPROVED_SCOPE = "outside_approved_scope"
REFUSAL_CAUSES = (UNDECLARED_TARGET, OUTSIDE_APPROVED_SCOPE)


# The plan's declared targets for this process, beside the scope the patch was installed
# with. Only `_refusal_cause` reads it.
_EXPECTED: Dict[str, Any] = {"entries": []}


def _is_localhost(name: str) -> bool:
    """A loopback destination: the literal name, or any address in 127/8 or ::1."""
    if name in ("localhost", "localhost.localdomain"):
        return True
    try:
        address = ipaddress.ip_address(name.split("%")[0])
    except ValueError:
        return False
    return address.is_loopback


def local_authorised(value: Optional[Any] = None) -> bool:
    """Whether this run carries an explicit authorisation for localhost.

    Not the fact of being localhost: the flag, with a reason in the run record.
    """
    if value is not None:
        return bool(value)
    return bool(str(os.environ.get(LOCAL_AUTHORISED_ENV, "") or "").strip())


def classify(host: Any, port: Optional[int] = None,
             entries: Sequence[str] = (), allowlist: Sequence[str] = (),
             authorised: Optional[Any] = None) -> str:
    """Which exit this destination is, in the order the three are consulted."""
    name = normalise(host)
    if not name:
        return NOT_ALLOWED
    if _in_scope(name, port, _entries(entries)):
        return PROGRAM_TARGET
    if _matches_allowlist(name, allowlist):
        return DISCOVERY_SOURCE
    if _is_localhost(name) and local_authorised(authorised):
        return LOCALHOST_AUTHORISED
    return NOT_ALLOWED


# Every connection the guard was asked about, in the order it was asked, allowed
# and refused alike. A run reports its request count from here and compares it
# with its own rows: a count the caller keeps about itself is the caller's claim,
# and this is the thing that was actually let out.
def _process_log() -> List[Dict[str, Any]]:
    """The log belongs to the process, not to one module object.

    A tool child imports the guard twice: the bootstrap does `import net_guard`
    because the engine directory is on its path, and the tool does
    `from engine import net_guard`. Those are two module objects with two sets of
    globals, so a log stored in one of them reads empty in the other - and a count
    taken from the empty one looks like a run that sent nothing. One holder in
    sys.modules is what both instances share.
    """
    name = "_arsenal_net_guard_connections"
    holder = sys.modules.get(name)
    if holder is None:
        holder = types.ModuleType(name)
        holder.entries = []
        sys.modules[name] = holder
    return holder.entries


_CONNECTIONS: List[Dict[str, Any]] = _process_log()


def connections() -> List[Dict[str, Any]]:
    """The connections the guard has judged, oldest first."""
    return [dict(entry) for entry in _CONNECTIONS]


def dump_connections(path: str) -> None:
    """Write the connections this process judged, for the run that started it.

    The log belongs to the process that made the decisions, which is the tool's child, not
    the run's parent. The child writes it out on exit, so the count a run reports is the
    number of connections the guard actually judged rather than the number of calls the
    caller remembers making.
    """
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(connections(), handle)
    except OSError:
        # A child that cannot write its log has still been guarded; the run records the
        # absence rather than treating it as zero.
        pass


def read_connections(path: str) -> Optional[List[Dict[str, Any]]]:
    """The child's log, or None when it did not write one."""
    try:
        with open(path, encoding="utf-8") as handle:
            entries = json.load(handle)
    except (OSError, ValueError):
        return None
    return entries if isinstance(entries, list) else None


def reset_connections() -> None:
    """Forget the log. A run calls this once, before its first request."""
    del _CONNECTIONS[:]


def expected_hosts() -> List[str]:
    """The hosts this process's plan declares its fixtures reach."""
    return list(_EXPECTED["entries"] or [])


def _refusal_cause(name: str, expected: Optional[Sequence[str]] = None) -> str:
    """Which refusal this was, from the facts the guard holds.

    Not a judgement about intent, and not a field a caller may set: the question is whether
    the host that was just refused is one the plan declared its fixtures would reach. When it
    is, the plan's scope and the plan's fixture disagree about the same run, and a person can
    settle which is right. When it is not, something tried to leave the scope it was given.
    The expected list is read only here - it never permits a connection - so a plan cannot
    widen its own scope by declaring a target.
    """
    names = {normalise(item) for item in _entries(expected if expected is not None
                                                  else _EXPECTED["entries"])}
    return UNDECLARED_TARGET if normalise(name) in names else OUTSIDE_APPROVED_SCOPE


def _refusal_words(name: str, cause: str, entries: Sequence[str]) -> str:
    """The refusal in words, so the cause is readable and not only a label."""
    scope = ", ".join(_entries(entries)) or "nothing"
    if cause == UNDECLARED_TARGET:
        return ("%r is the target this run's plan declares for its fixture and it is not in "
                "the plan's own scope (%s): the plan disagrees with itself, and no connection "
                "was made" % (name, scope))
    return ("an attempt to reach %r was made and it is outside the approved scope (%s), so it "
            "was blocked; the attempt is recorded, and a decision taken afterwards does not "
            "make it authorised" % (name, scope))


def check(host: Any, port: Optional[int], entries: Sequence[str],
          allowlist: Sequence[str], claimed_host: Optional[str] = None,
          authorised: Optional[Any] = None,
          expected: Optional[Sequence[str]] = None) -> None:
    """Judge one connection, log the verdict, and raise unless it is allowed."""
    name = normalise(host)
    try:
        _check(name, port, entries, allowlist, claimed_host, authorised)
    except OutOfScope as exc:
        cause = _refusal_cause(name, expected)
        _CONNECTIONS.append({"host": name, "port": port, "claimed_host": claimed_host,
                             "verdict": "refused", "cause": cause,
                             "reason": "%s (%s)" % (_refusal_words(name, cause, entries),
                                                     exc)})
        raise
    _CONNECTIONS.append({"host": name, "port": port, "claimed_host": claimed_host,
                         "verdict": "allowed", "cause": None, "reason": None})


def _check(name: str, port: Optional[int], entries: Sequence[str],
           allowlist: Sequence[str], claimed_host: Optional[str] = None,
           authorised: Optional[Any] = None) -> None:
    """Raise OutOfScope unless this connection is one the run may make."""
    if not entries:
        # No scope is not one refusal but three exits: a discovery source passes
        # and carries no program header, localhost passes only with an explicit
        # authorisation, and everything else - which includes every program
        # asset, and any name that is also a program asset - is refused.
        kind = classify(name, port, entries, allowlist, authorised)
        if kind == DISCOVERY_SOURCE:
            return
        if kind == LOCALHOST_AUTHORISED:
            return
        # Everything left is a program's asset by default, and a program asset
        # with no scope is the case the guard exists for.
        raise OutOfScope(
            "%r is a program target and this run has no scope, so no connection was "
            "made: an absent scope is not an authorisation" % name
        )
    if not name:
        raise OutOfScope("a connection with no host cannot be in scope")
    in_scope = _in_scope(name, port, entries)
    if not (in_scope or _matches_allowlist(name, allowlist)):
        raise OutOfScope(
            "%s refused %r: %s does not include it, so the request was not sent"
            % (refusal.PARTY_LABELS[refusal.APP_GUARD], name, list_name())
        )
    if in_scope and not _is_literal(name) and resolves_inward(name):
        # The scope named a host, not a network. A name that reaches a private
        # range is a request into the estate's inside, which no program's scope
        # authorises.
        raise OutOfScope(
            "%r is in scope by name and resolves into a private or loopback range, "
            "so the request was not sent" % name
        )
    if claimed_host is None:
        return
    claimed = normalise(str(claimed_host).split(":")[0])
    if not claimed:
        return
    if claimed != name:
        raise OutOfScope(
            "the connection went to %r and the request claimed %r; both have to be "
            "in scope and they have to agree" % (name, claimed)
        )
    if not (_in_scope(claimed, None, entries) or _matches_allowlist(claimed, allowlist)):
        raise OutOfScope(
            "%s refused %r: %s does not include it, so the request was not sent"
            % (refusal.PARTY_LABELS[refusal.APP_GUARD], claimed, list_name())
        )


# The scope of the request being served, when the process serves more than one.
# install() is process-wide and one install serves every request in it, so the
# list it was installed with cannot be the answer for all of them: the app sets
# this before it runs anything that reaches the network, and clears it after.
# None means "no scope set", and that refuses every connection rather than
# falling back to the list the patch was installed with.
# "set" separates the two ways of having no request scope: never set, where the
# install-time list applies, and cleared, where nothing does and every connection
# is refused.
_CURRENT: Dict[str, Any] = {"entries": None, "set": False}

# The ceiling: the scope the patch was installed with, when it was given one. A
# request may narrow inside it and never widen past it, because otherwise any
# module can reopen the door the guard closed by calling set_scope with a longer
# list.
_CEILING: Dict[str, Any] = {"entries": None}


class ScopeWidened(OutOfScope):
    """A scope that would allow something the process was never authorised for."""


def _entries(raw: Optional[Sequence[str]]) -> List[str]:
    return [str(item) for item in (raw or []) if str(item or "").strip()]


def _within(wanted: Sequence[str], ceiling: Sequence[str]) -> bool:
    """Whether every entry wanted is already inside the ceiling.

    The same question `_in_scope` asks of a connection, asked of an entry, so the two
    can never disagree about the same host: a host is inside the ceiling exactly when a
    connection to it would be allowed, and a network is inside when a ceiling network
    contains it - containment, not string equality, because `192.0.2.0/24` is inside
    `192.0.2.0/16` and is not the same string. An entry neither reading can parse is
    refused: an entry the guard cannot read is not evidence of coverage.

    This asks `_in_scope`'s question; it never answers a question `_in_scope` would
    refuse. Both read `engine.hostmatch`, so a wildcard zone in the ceiling covers the
    hosts under it here for the same reason a connection to one is allowed there.
    """
    allowed = _entries(ceiling)
    for entry in (wanted or []):
        host, port = split_entry(entry)
        if not host:
            # An entry the guard cannot read is not evidence of coverage.
            return False
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError:
            network = None
        if network is not None:
            if not any(_network_contains(other, network) for other in allowed):
                return False
            continue
        if not _in_scope(host, port, allowed):
            return False
    return True


def _network_contains(entry: str, network: Any) -> bool:
    """Whether this ceiling entry is a network that contains the wanted one."""
    host, _port = split_entry(entry)
    if not host:
        return False
    try:
        outer = ipaddress.ip_network(host, strict=False)
    except ValueError:
        return False
    try:
        return network.subnet_of(outer)
    except (AttributeError, TypeError):
        return network.prefixlen >= outer.prefixlen and network.network_address in outer


def set_scope(entries: Optional[Sequence[str]]) -> None:
    """Set the hosts this request may reach. An empty list refuses everything.

    Narrowing is allowed; widening is refused. A process installed with a scope
    may only narrow inside it, and a process installed with none may set a scope
    only when it has been cleared first - so a module cannot append a host to the
    scope of the request it is serving.
    """
    wanted = _entries(entries)
    ceiling = _CEILING["entries"]
    if ceiling is not None:
        if not _within(wanted, ceiling):
            raise ScopeWidened(
                "this process was installed with a scope that does not include %r, "
                "and a request may narrow that scope but not widen it"
                % [entry for entry in wanted if entry not in set(_entries(ceiling))]
            )
    elif _CURRENT["entries"] is not None:
        current = _CURRENT["entries"]
        if not _within(wanted, current):
            raise ScopeWidened(
                "the scope for this request is already set and %r is not inside it; "
                "clear the scope first, so a widening is a decision and not a side "
                "effect" % [entry for entry in wanted if entry not in set(current)]
            )
    _CURRENT["entries"] = wanted
    _CURRENT["set"] = True


def clear_scope() -> None:
    """Forget the scope, so the next connection is refused until one is set."""
    _CURRENT["entries"] = None
    _CURRENT["set"] = True


def current_scope() -> Optional[List[str]]:
    """The scope in force, or None when nothing has set one."""
    return None if _CURRENT["entries"] is None else list(_CURRENT["entries"])


def _active(installed: Sequence[str]) -> List[str]:
    """The scope that applies.

    A request that set its own scope is judged by that scope, and a request that
    cleared it is judged by nothing - which refuses. Only a process that has
    never set one falls back to the list the patch was installed with, which is
    the child the runner starts.
    """
    if _CURRENT["set"]:
        return list(_CURRENT["entries"] or [])
    return list(installed or [])


# The name of the list this process was installed with. One install per process,
# like the scope it names, so one holder.
_LIST: Dict[str, str] = {"name": ""}


def list_name(value: Optional[Any] = None) -> str:
    """Which list the guard holds, as the installer named it.

    Read by every refusal sentence. An installer that named nothing gets the
    sentence that says so rather than a party it cannot know.
    """
    if value is not None:
        return str(value).strip() or UNNAMED_LIST
    return _LIST["name"] or UNNAMED_LIST


def install(entries: Optional[Sequence[str]] = None,
            allowlist: Optional[Sequence[str]] = None,
            expected: Optional[Sequence[str]] = None,
            scope_list: Optional[str] = None) -> bool:
    """Patch http.client so an out-of-scope connection never leaves.

    Idempotent, like the header patch beside it: one install per process, and a
    second call keeps the first list, because a run has one scope.

    `expected` is the set of hosts the plan says its fixtures reach. It is kept for naming a
    refusal and for nothing else: it is never consulted to decide whether a connection is
    allowed.
    """
    allowed = list(entries if entries is not None else parse_entries(os.environ.get(SCOPE_ENV)))
    _LIST["name"] = list_name(scope_list if scope_list is not None
                              else os.environ.get(LIST_ENV, ""))
    _EXPECTED["entries"] = _entries(expected if expected is not None
                                     else parse_entries(os.environ.get(EXPECTED_ENV)))
    _CEILING["entries"] = list(allowed) if allowed else None
    names = list(allowlist if allowlist is not None else load_allowlist())
    try:
        import http.client
    except ImportError:  # pragma: no cover - stdlib is always there
        return False
    connection = http.client.HTTPConnection
    if getattr(connection.connect, "_arsenal_net_guard", False):
        return True
    original_connect = connection.connect
    original_putheader = connection.putheader

    def connect(self):
        claimed = getattr(self, "_arsenal_claimed_host", None)
        check(self.host, self.port, _active(allowed), names, claimed_host=claimed,
              expected=_EXPECTED["entries"])
        return original_connect(self)

    def putheader(self, header, *values):
        if str(header).lower() == "host" and values:
            claimed = str(values[0])
            # Recorded rather than checked alone: the socket may not have been
            # opened yet, and connect() is where both values are compared.
            self._arsenal_claimed_host = claimed
        return original_putheader(self, header, *values)

    for patched in (connect, putheader):
        patched._arsenal_net_guard = True
    connection.connect = connect
    connection.putheader = putheader

    # urllib3 defines its own connect(), so a patch on the stdlib class is not
    # reached by anything built on it - and `requests` is built on it. The same
    # check is installed on the subclasses, or the modules that use requests
    # would be exactly the ones this guard does not see.
    try:
        import urllib3
    except ImportError:
        return True
    for name in ("HTTPConnection", "HTTPSConnection"):
        klass = getattr(urllib3.connection, name, None)
        original = getattr(klass, "connect", None)
        if klass is None or original is None:
            continue
        if getattr(original, "_arsenal_net_guard", False):
            continue

        def guarded_connect(self, original=original):
            check(self.host, self.port, _active(allowed), names,
                  claimed_host=getattr(self, "_arsenal_claimed_host", None),
                  expected=_EXPECTED["entries"])
            return original(self)

        guarded_connect._arsenal_net_guard = True
        klass.connect = guarded_connect
    return True


def snapshot() -> Dict[str, Any]:
    """What install() and the scope setters change, so a caller can put it back.

    The guard is process-wide on purpose: one install serves every request in the
    process, which is the property the child depends on. A caller that installs it
    to exercise one refusal - a test, or a run that guards a single phase - has to
    be able to restore what it replaced, or the next request in the same process is
    judged against a scope it never set. That leak is not theoretical: it made
    eleven files fail in a single-process suite run while each of them passed alone.
    """
    import http.client

    try:
        import urllib3
    except ImportError:  # pragma: no cover - requests pulls urllib3 in
        urllib3 = None
    state: Dict[str, Any] = {
        "client": {name: getattr(http.client.HTTPConnection, name, None)
                   for name in ("connect", "putheader")},
        "urllib3": {},
        "current": dict(_CURRENT),
        "ceiling": dict(_CEILING),
        "list": dict(_LIST),
        "expected": list(_EXPECTED["entries"]),
        "connections": connections(),
    }
    if urllib3 is not None:
        for name in ("HTTPConnection", "HTTPSConnection"):
            klass = getattr(urllib3.connection, name, None)
            if klass is not None:
                state["urllib3"][name] = getattr(klass, "connect", None)
    return state


def restore(state: Dict[str, Any]) -> None:
    """Put back exactly what snapshot() found."""
    import http.client

    try:
        import urllib3
    except ImportError:  # pragma: no cover
        urllib3 = None
    for name, value in (state.get("client") or {}).items():
        if value is not None:
            setattr(http.client.HTTPConnection, name, value)
    if urllib3 is not None:
        for name, value in (state.get("urllib3") or {}).items():
            klass = getattr(urllib3.connection, name, None)
            if klass is not None and value is not None:
                setattr(klass, "connect", value)
    for holder, key in ((_CURRENT, "current"), (_CEILING, "ceiling"), (_LIST, "list")):
        holder.clear()
        holder.update(state.get(key) or {})
    _EXPECTED["entries"] = list(state.get("expected") or [])
    del _CONNECTIONS[:]
    _CONNECTIONS.extend(state.get("connections") or [])


def env_for(entries: Optional[Sequence[str]] = None,
            expected: Optional[Sequence[str]] = None,
            scope_list: Optional[str] = None) -> Dict[str, str]:
    """The environment a child needs so the bootstrap installs this guard."""
    if entries is None:
        return {}
    wanted = [str(item) for item in entries if str(item or "").strip()]
    env = {}
    if not wanted:
        # An empty list is still a list: it is the fail-closed case, and it is
        # sent rather than omitted so the child cannot mistake it for no run.
        env[SCOPE_ENV] = "[]"
    else:
        env[SCOPE_ENV] = json.dumps(wanted, sort_keys=True)
    if expected is not None:
        # Sent beside the scope so a refusal can name its cause. Absent means "the plan
        # declared no target", which is a fact rather than a missing value.
        env[EXPECTED_ENV] = json.dumps([str(item) for item in expected
                                        if str(item or "").strip()], sort_keys=True)
    # Always sent with a scope: a refusal has to say whose list refused, and the
    # child cannot work that out for itself.
    env[LIST_ENV] = list_name(scope_list)
    return env
