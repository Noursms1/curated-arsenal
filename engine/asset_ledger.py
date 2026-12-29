# -*- coding: utf-8 -*-
"""One row per discovered asset, per program, kept across runs.

The scope check answers a question about one host at one moment, and the run
report carries that answer for the run that asked it. Neither survives the run.
A host discovered in March and scanned in April left no record saying when it was
first seen, what named it, or what the program's scope said about it then.

A row is that record:

* the host;
* the sources that named it - the discovery source when the caller knows one
  (`crt`, `certspotter`, `wayback`...), or the seed a declaration carried;
* `first_seen` and `last_seen`, so "first seen" means first ever for this
  program and not first in this run;
* a verdict, one of `allowed`, `refused` or `not_decided`, with the sentence
  that refused it when it is `refused`.

The verdict is written at the moment it is decided and before the step it
authorises: the declaration channel's answer is recorded before the child's
request goes out (`engine.recon_authority`), and the app's own scope check is
recorded before the tool starts (`engine.security.ApiCall.authorize`). Discovery
that no verdict has been asked about yet is recorded as `not_decided`, which is a
fact about the ledger and never a permission.

Storage is the deployment's existing state store (Redis REST in production, a
JSON document locally), under a key of its own, so a row survives the process
and nothing here depends on a writable filesystem. It is the same store
`engine.history` uses, chosen for the same reason: one place decides which store
this deployment has.

A program's ledger is one document and every write rewrites it whole, so a write
that reads, changes and saves loses whatever landed in between. Every write here
is therefore a compare-and-set on the store's revision, the same one
`engine.access` uses: read the document and the revision it was read at, apply
the change to that copy, and save only if the revision is still current. When it
is not, the change is re-applied from the top against the document as it now is,
never re-sent as the copy the writer already had - re-sending is what writes over
the other writer's row. The retry is bounded, and a writer that keeps losing is
refused with `state_conflict` rather than allowed to overwrite the newest row.

Four things this module will not do:

* drop a host silently. Past `MAX_HOSTS` or `MAX_BYTES` a write is refused
  rather than evicting, and the refusal is kept in the document's own
  `not_written` record, so a later reader learns that this ledger is missing a
  host instead of reading a complete-looking ledger that is not one;
* downgrade a verdict. A later `not_decided` observation never overwrites an
  `allowed` or a `refused` row, and a decision keeps the time and the sentence it
  was decided with;
* invent a source. A row written from a declaration carries the seed the child
  sent; a row written from a report carries the source names the chain recorded;
* let a row loss pass for a quiet day. A refusal or a `not_decided` row that
  could not be written leaves the decision standing; an `allowed` row that could
  not be written does not, and the caller stops the step instead
  (`engine.recon_authority` and `engine.security` both do).
"""
from __future__ import annotations

import datetime
import json
import random
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from engine import access

DOC_VERSION = 1
# A program's ledger is one document, and it is read and written per decision.
# These are the bounds that keep that affordable: past the host cap or the byte
# cap a write is refused rather than allowed to grow the document without limit.
MAX_HOSTS = 2000
MAX_BYTES = 2 * 1024 * 1024
DEFAULT_PAGE = 200

# How many times a write that lost a race is re-applied before it is refused.
# Same bound and same reasoning as `engine.access.MAX_WRITE_ATTEMPTS`: three is
# enough for a burst of simultaneous writers to settle, and short enough that a
# caller waits for one answer instead of for a queue to drain.
MAX_WRITE_ATTEMPTS = 3

# What a losing writer waits before it tries again. Three attempts with no pause
# is three writers reading the same document at the same moment, which is the
# shape that loses: the retry has to land after the winner's write, not beside
# it. The wait is randomised because two writers that pause for exactly the same
# time collide again, and it doubles with each attempt so a burst spreads out.
# The whole wait is capped, named, and never exceeded: a caller waiting on a
# ledger write must not wait longer than this before it is told to try again.
RETRY_BACKOFF_BASE_SECONDS = 0.05
RETRY_BACKOFF_TOTAL_SECONDS = 0.40

# How many hosts a full ledger keeps the names of. The count is unbounded and the
# names are bounded: a reader is told how many were not recorded, and the newest
# of them by name, without the record of the gap growing the document that could
# not hold the row in the first place.
MAX_NOT_WRITTEN = 200

ALLOWED = "allowed"
REFUSED = "refused"
NOT_DECIDED = "not_decided"
VERDICTS = (ALLOWED, REFUSED, NOT_DECIDED)

# Why a write was refused. Named so a caller can act on the reason rather than on
# the sentence: a conflict is retried by the next caller, a full ledger is not.
FULL_HOSTS = "ledger_full_hosts"
FULL_BYTES = "ledger_full_bytes"
CONFLICT = "state_conflict"
UNAVAILABLE = "ledger_unavailable"


class LedgerError(RuntimeError):
    """The ledger could not be read or written, and says why."""

    def __init__(self, message: str, reason: str = "ledger_error"):
        super().__init__(message)
        self.message = message
        self.reason = reason


def store_from_env():
    """The deployment's store, under a ledger key of its own.

    Same shape as `engine.history.store_from_env`: the state store this
    deployment is configured with, given a key that belongs to this module, so
    the ledger and the run history never overwrite each other.
    """
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(
            base.url, base.token, "%s:assets" % base.prefix
        )
    return access.FileStateStore(base.path + ".assets.json")


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def normalise_host(host: Any) -> str:
    """A host as a row keys it: lower case, no port, no trailing dot."""
    text = str(host or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        from urllib.parse import urlsplit

        try:
            text = (urlsplit(text).hostname or "").lower()
        except ValueError:
            return ""
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.rstrip(".")


def _empty(program: str) -> Dict[str, Any]:
    return {"version": DOC_VERSION, "program": program, "updated_at": now(), "hosts": {},
            "not_written": [], "not_written_total": 0}


def _read(store: Any, program: str):
    """The document and the revision it was read at.

    The revision comes from the same call as the document wherever the store can
    give both at once (`load_with_revision`), because a document read under one
    revision and written under another is exactly the write this module is
    guarding against.
    """
    loader = getattr(store, "load_with_revision", None)
    try:
        if loader is not None:
            payload, revision = loader()
        else:
            payload, revision = store.load_doc(), 0
    except access.StateUnavailable as exc:
        raise LedgerError("the ledger could not be read: %s" % exc, reason=UNAVAILABLE)
    if not isinstance(payload, dict) or not isinstance(payload.get("hosts"), dict):
        return _empty(program), int(revision or 0)
    payload.setdefault("version", DOC_VERSION)
    payload.setdefault("not_written", [])
    payload.setdefault("not_written_total", 0)
    payload["program"] = program
    return payload, int(revision or 0)


def _save(store: Any, document: Dict[str, Any], revision: int) -> bool:
    """Write the document only if the revision it was read at is still current."""
    writer = getattr(store, "compare_and_set", None)
    try:
        if writer is not None:
            return bool(writer(document, revision))
        store.save_doc(document)
        return True
    except access.StateUnavailable as exc:
        raise LedgerError("the ledger could not be written: %s" % exc, reason=UNAVAILABLE)


def _size(document: Dict[str, Any]) -> int:
    return len(json.dumps(document, ensure_ascii=False).encode("utf-8"))


def _sources(existing: Sequence[Any], new: Iterable[Any]) -> List[str]:
    out: List[str] = [str(item) for item in (existing or []) if str(item or "").strip()]
    for item in new or ():
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def _note_not_written(document: Dict[str, Any], host: str, reason: str, stamp: str) -> None:
    """Keep the refusal in the document that refused it.

    A refusal returned to a caller lives as long as the caller's report. The host
    it refused is missing from the ledger for good, so the fact that it is missing
    is kept where the ledger is: a bounded list of names and an unbounded count.
    """
    entries = document.get("not_written")
    if not isinstance(entries, list):
        entries = []
    entries.append({"host": host, "reason": reason, "at": stamp})
    document["not_written"] = entries[-MAX_NOT_WRITTEN:]
    try:
        document["not_written_total"] = int(document.get("not_written_total") or 0) + 1
    except (TypeError, ValueError):
        document["not_written_total"] = 1


def _trim_to_cap(document: Dict[str, Any]) -> bool:
    """Make room by shortening the not-written record, not by dropping a row.

    A ledger that is at its byte cap still has to be able to say that it refused
    a host, or the refusal disappears exactly when the ledger is least able to
    hold anything. The record shrinks first; the count stays.
    """
    if _size(document) <= MAX_BYTES:
        return True
    entries = document.get("not_written")
    if isinstance(entries, list) and len(entries) > 1:
        document["not_written"] = entries[-1:]
        if _size(document) <= MAX_BYTES:
            return True
    if isinstance(entries, list) and entries:
        document["not_written"] = []
        if _size(document) <= MAX_BYTES:
            return True
    return False


def _apply(
    document: Dict[str, Any],
    name: str,
    *,
    sources: Optional[Iterable[Any]],
    verdict: Optional[str],
    sentence: Optional[str],
    reason: Optional[str],
    stamp: str,
    run_id: Optional[str],
) -> Dict[str, Any]:
    """Apply one row change to a document read at some revision.

    Everything that decides whether the change is allowed - the host cap, the
    byte cap - is decided here, against this document, inside the same write that
    would save it. A cap checked before the read is a cap a race can walk past.
    """
    hosts = document["hosts"]
    row = hosts.get(name)
    before = dict(row) if isinstance(row, dict) else None
    if row is None:
        if len(hosts) >= MAX_HOSTS:
            return {"refused": FULL_HOSTS, "host": name,
                    "message": ("the ledger for this program already holds %d hosts, its "
                                "cap, so %r was not recorded" % (len(hosts), name))}
        row = {
            "host": name,
            "sources": [],
            "first_seen": stamp,
            "last_seen": stamp,
            "verdict": NOT_DECIDED,
            "sentence": None,
            "reason": None,
            "decided_at": None,
            "run_count": 0,
            "last_run": None,
        }
        hosts[name] = row
    row["first_seen"] = min(str(row.get("first_seen") or stamp), stamp)
    row["last_seen"] = max(str(row.get("last_seen") or stamp), stamp)
    row["sources"] = _sources(row.get("sources") or [], sources or ())
    if run_id:
        if str(row.get("last_run") or "") != str(run_id):
            row["run_count"] = int(row.get("run_count") or 0) + 1
        row["last_run"] = str(run_id)
    if verdict in (ALLOWED, REFUSED):
        # A decision replaces an earlier decision of the other kind: the scope
        # can change, and the newest reading is the one a run stands on. The time
        # and the sentence move with it, so a row never pairs one decision's
        # verdict with another decision's words.
        row["verdict"] = verdict
        row["reason"] = reason
        row["sentence"] = sentence if verdict == REFUSED else None
        row["decided_at"] = stamp
    if _size(document) > MAX_BYTES:
        if before is None:
            hosts.pop(name, None)
        else:
            hosts[name] = before
        return {"refused": FULL_BYTES, "host": name,
                "message": ("the ledger for this program is at its %d-byte cap, so %r "
                            "was not recorded" % (MAX_BYTES, name))}
    return {"row": dict(row)}


def _wait_before_retry(attempt: int, slept: float) -> float:
    """Wait a short, randomised, doubling time before re-applying a lost write.

    Returns what it actually slept, so the caller can hold the total under
    `RETRY_BACKOFF_TOTAL_SECONDS` however many attempts there are. A cap of zero
    (or a test that wants the old behaviour) sleeps nothing.
    """
    if RETRY_BACKOFF_TOTAL_SECONDS <= 0:
        return 0.0
    ceiling = RETRY_BACKOFF_BASE_SECONDS * (2 ** (attempt - 1))
    room = RETRY_BACKOFF_TOTAL_SECONDS - slept
    if room <= 0:
        return 0.0
    # The draw comes from the top half of the ceiling, so the floor is a floor and
    # not a hope: the previous draw, `uniform(0, ceiling)`, was below the base on
    # average and below any floor a caller could rely on. The clip to `room` comes
    # after the draw and the ceiling wins, so a room narrower than the floor yields
    # the room - the floor holds only when the remaining room allows it.
    pause = min(random.uniform(ceiling / 2.0, ceiling), room)
    if pause > 0:
        time.sleep(pause)
    return pause


def _write(store: Any, program: str, mutate: Callable[[Dict[str, Any]], Dict[str, Any]],
           stamp: str) -> Dict[str, Any]:
    """One change, applied under a revision and re-applied when it loses the race.

    The re-application is the whole point: a retry that saved the copy it had
    already built would write over whatever landed in between, which is the
    defect this exists to stop.
    """
    slept = 0.0
    for attempt in range(MAX_WRITE_ATTEMPTS):
        if attempt:
            # Before the second and third attempt, not after the last one: the
            # last attempt is followed by a refusal, not by another try.
            slept += _wait_before_retry(attempt, slept)
        document, revision = _read(store, program)
        outcome = mutate(document)
        if "refused" in outcome:
            _note_not_written(document, outcome.get("host") or "", outcome["refused"], stamp)
        document["updated_at"] = now()
        if not _trim_to_cap(document):
            raise LedgerError(
                "the ledger for this program cannot hold another row and cannot record "
                "that it refused one: it is at its %d-byte cap with the not-written "
                "record empty" % MAX_BYTES,
                reason=FULL_BYTES)
        if _save(store, document, revision):
            return outcome
        if attempt + 1 >= MAX_WRITE_ATTEMPTS:
            break
    raise LedgerError(
        "the ledger for this program changed while this row was being written, so "
        "nothing was saved. The other change is intact; try this one again.",
        reason=CONFLICT)


def record(
    store: Any,
    program: str,
    host: str,
    *,
    sources: Optional[Iterable[Any]] = None,
    verdict: Optional[str] = None,
    sentence: Optional[str] = None,
    reason: Optional[str] = None,
    at: Optional[str] = None,
    run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Write or update one row, and return it as stored.

    `first_seen` is kept from the earliest write. A decided verdict is never
    replaced by `not_decided`, and a decision keeps the time and the sentence it
    was decided with. A refused write raises, naming why: `state_conflict` when
    another writer kept winning, `ledger_full_hosts` or `ledger_full_bytes` when
    the document is at a cap.
    """
    name = normalise_host(host)
    if not name:
        raise LedgerError("a row needs a host", reason="no_host")
    if verdict is not None and verdict not in VERDICTS:
        raise LedgerError("unknown verdict %r" % (verdict,), reason="unknown_verdict")
    stamp = at or now()

    def mutate(document: Dict[str, Any]) -> Dict[str, Any]:
        return _apply(document, name, sources=sources, verdict=verdict, sentence=sentence,
                      reason=reason, stamp=stamp, run_id=run_id)

    outcome = _write(store, program, mutate, stamp)
    if "row" in outcome:
        return dict(outcome["row"])
    raise LedgerError(outcome["message"], reason=outcome["refused"])


def rows(store: Any, program: str) -> List[Dict[str, Any]]:
    """Every row for one program, newest first, then by host."""
    document, _revision = _read(store, program)
    items = [dict(row) for row in document["hosts"].values()]
    items.sort(key=lambda row: (str(row.get("first_seen") or ""), str(row.get("host") or "")),
               reverse=True)
    return items


def not_written(store: Any, program: str) -> Dict[str, Any]:
    """What this ledger knows it does not hold.

    The hosts a write refused, newest first, and how many there have been. A
    reader that reports a program's assets from this ledger reads this too: a
    ledger at its cap is not a complete list of what the program has.
    """
    document, _revision = _read(store, program)
    entries = document.get("not_written")
    items = [dict(item) for item in entries if isinstance(item, dict)] \
        if isinstance(entries, list) else []
    items.reverse()
    try:
        total = int(document.get("not_written_total") or 0)
    except (TypeError, ValueError):
        total = len(items)
    return {"hosts": items, "total": total}


def page(items: Sequence[Dict[str, Any]], cursor: Optional[Any] = None,
         size: int = DEFAULT_PAGE) -> Dict[str, Any]:
    """One page of rows, with the total and the cursor for the next page.

    Paging rather than truncation: a caller that stops reading a page knows how
    many rows there are and where to continue, and nothing is dropped on the way
    out.
    """
    try:
        start = max(0, int(str(cursor or 0)))
    except (TypeError, ValueError):
        raise LedgerError("the cursor is a whole number of rows to skip",
                          reason="bad_cursor")
    width = max(1, int(size or DEFAULT_PAGE))
    window = [dict(item) for item in items[start:start + width]]
    following = start + len(window)
    return {
        "rows": window,
        "total": len(items),
        "page_size": width,
        "cursor": str(start),
        "next_cursor": str(following) if following < len(items) else None,
    }


def program_page(store: Any, program: str, cursor: Optional[Any] = None,
                 size: int = DEFAULT_PAGE) -> Dict[str, Any]:
    """The ledger for one program, one page at a time.

    `not_written_total` rides with the page so a reader cannot mistake a page for
    the whole ledger: a program whose ledger refused a host says so here.
    """
    document, _revision = _read(store, program)
    items = [dict(row) for row in document["hosts"].values()]
    items.sort(key=lambda row: (str(row.get("first_seen") or ""), str(row.get("host") or "")),
               reverse=True)
    result = page(items, cursor=cursor, size=size)
    try:
        result["not_written_total"] = int(document.get("not_written_total") or 0)
    except (TypeError, ValueError):
        result["not_written_total"] = 0
    return result


def record_discovered(store: Any, program: str, report: Dict[str, Any],
                      run_id: Optional[str] = None) -> Dict[str, Any]:
    """Write a `not_decided` row for every host the chain discovered.

    The sources come from the chain's own subdomain step, which keeps them per
    host (`engine.sources.ct`): the names are what told the run the host exists,
    and a row without them cannot answer "where did this come from".

    Each host is its own write, so one host the ledger refuses does not take the
    others with it, and what was refused is reported both to the caller and in
    the ledger's own not-written record.
    """
    step = ((report or {}).get("steps") or {}).get("subdomains") or {}
    written = 0
    refused: List[Dict[str, str]] = []
    for item in step.get("hosts") or ():
        if not isinstance(item, dict):
            continue
        host = item.get("host")
        if not host:
            continue
        try:
            record(store, program, host,
                   sources=item.get("sources") or (),
                   verdict=NOT_DECIDED, at=None, run_id=run_id)
            written += 1
        except LedgerError as exc:
            refused.append({"host": str(host), "reason": exc.reason})
    return {"written": written, "not_written": refused, "not_written_count": len(refused),
            "hosts_seen": len(step.get("hosts") or ())}
