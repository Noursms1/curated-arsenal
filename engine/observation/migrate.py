# -*- coding: utf-8 -*-
"""Moving a record written under the old token onto the new one, with its origin kept.

The rename from `unsupported` to `not_supported` refuses the old token by name on the read
path: a record carrying it does not verify, and it is not read as the new name. That is the
right default, and it leaves one gap. A record written before the rename is still a record:
it says something, and refusing it forever loses what it says rather than protecting it.

This module is that gap closed, once, explicitly, per record. It rewrites the state onto
the new token and writes a `migrated` block onto the record itself, so the record carries
its own origin afterwards:

    from_state     the token the record was written with - the literal, not a flag
    original_hash  the digest the record had before the rewrite
    filled         the fields this module supplied, so a reader can tell what the record
                   said from what the migration put there
    by, at         what ran it, and when

The block sits inside the body the record's hash covers, so it cannot be added, edited or
removed without the hash noticing, and a later revision that linked the pre-migration hash
still has something to point at.

Two limits, because the alternative is a record that lies:

* It fills only what the model derives without new evidence: `record_type` for a record
  written under this schema, and `place` from the new state's own table. It never supplies
  `reason`, `link` or `contradiction`.
* A record that reached the old token without the contradiction it rests on stays
  unverifiable after migration. The migration reports it as unverifiable with the problems
  it still has, rather than making it pass. So does a record whose stored place disagrees
  with the place its new state allows: the migration keeps what the record said and reports
  the disagreement instead of overwriting it.

What this module does not do is touch a store. It takes a record and returns a record, so a
store migration is a caller's decision, made with a dry run and a count, not a side effect
of importing this.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from engine.observation import canonical, claims

BY = "engine/observation/migrate.py"


class MigrationRefused(ValueError):
    """A record this module will not rewrite, and why."""


def _body(record: Dict[str, Any]) -> Dict[str, Any]:
    """The record without its stored hash: the part the hash is computed over."""
    return {key: value for key, value in record.items() if key != "hash"}


def migrate(record: Any, *, at: str, by: str = BY) -> Dict[str, Any]:
    """One old record, rewritten onto the new token, with its origin on it.

    Returns the sealed record, the fields this module supplied, and the problems it still
    has. A non-empty `problems` list is not a failure of the migration: it is a record that
    is still not evidence, reported as such.
    """
    if not isinstance(record, dict):
        raise MigrationRefused("a record is a mapping")
    block = record.get(claims.MIGRATED)
    if block is not None:
        carried = block if isinstance(block, dict) else {}
        raise MigrationRefused(
            "this record was already migrated from %r at %r: migrating it again would "
            "replace the origin it carries with a later one"
            % (carried.get("from_state"), carried.get("at")))
    if record.get("schema") != claims.SCHEMA:
        raise MigrationRefused(
            "the record's schema is %r, not %r: a record written under another number is "
            "not read in part" % (record.get("schema"), claims.SCHEMA))
    if record.get("state") != claims.LEGACY_UNSUPPORTED:
        raise MigrationRefused(
            "the state is %r, not the old token %r: there is nothing here to migrate"
            % (record.get("state"), claims.LEGACY_UNSUPPORTED))
    original_hash = record.get("hash")
    if not canonical.is_digest(original_hash):
        raise MigrationRefused(
            "the record carries no hash, so there is no origin to keep")
    if original_hash != claims.digest_of(record):
        raise MigrationRefused(
            "the record's hash does not cover its contents: rewriting it would hand a "
            "record that was already changed the provenance of a migration")
    if not str(at or "").strip():
        raise MigrationRefused("a migration says when it ran")
    if not str(by or "").strip():
        raise MigrationRefused("a migration says what ran it")

    migrated = _body(record)
    migrated["state"] = claims.NOT_SUPPORTED
    filled: List[str] = []
    if not str(migrated.get("record_type") or "").strip():
        migrated["record_type"] = claims.RECORD_CLAIM
        filled.append("record_type")
    if not str(migrated.get("place") or "").strip():
        migrated["place"] = claims.place_for(claims.NOT_SUPPORTED)
        filled.append("place")
    migrated[claims.MIGRATED] = {
        "from_state": claims.LEGACY_UNSUPPORTED,
        "original_hash": original_hash,
        "filled": filled,
        "by": by,
        "at": at,
    }
    sealed = claims.seal(migrated)
    return {"record": sealed, "filled": filled, "problems": claims.verify(sealed)}


def migrate_all(records: Any, *, at: str, by: str = BY) -> Dict[str, Any]:
    """Every record in the list, with each outcome counted beside the total.

    `refused` holds one entry per record this module would not rewrite, with its index and
    the reason, so a count of refusals is never a bare number.
    """
    migrated: List[Dict[str, Any]] = []
    refused: List[Dict[str, Any]] = []
    unverifiable = 0
    for index, record in enumerate(records or []):
        try:
            result = migrate(record, at=at, by=by)
        except MigrationRefused as exc:
            refused.append({
                "index": index,
                "revision": (record or {}).get("revision")
                if isinstance(record, dict) else None,
                "why": str(exc),
            })
            continue
        migrated.append(result["record"])
        if result["problems"]:
            unverifiable += 1
    return {
        "records": migrated,
        "migrated": len(migrated),
        "refused": refused,
        "unverifiable": unverifiable,
        "verifiable": len(migrated) - unverifiable,
        "total": len(records or []),
        "record_type": claims.RECORD_CLAIM,
    }
