# -*- coding: utf-8 -*-
"""A policy is a text and a reading of it, and the reading is the record.

Two programs can serve the same policy text to two readers on two days, and the
interesting fact is not only the text: it is who read it, from where, when, and
whether they saw the whole page. A hash of the text alone loses all of that, so
the same sentence read by a different account under different visibility looks
identical in the record and the provenance of the two readings is gone.

So the text is stored once, by hash, and every read is its own snapshot:

    blob      the bytes, once, addressed by their sha256
    snapshot  program, source, time, reader, completeness, visibility, and the
              account label it was read under

A token is never stored. The account field holds a label a person can read
("nour", "public"), and a value that looks like a credential is refused rather
than written into the record.

Scope pages get the same treatment plus one field the policy does not need:
completeness. A scope list read halfway is a scope list that will refuse a
target it never saw, so the snapshot says how many pages were read and whether
that was all of them.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

from engine.observation import canonical

BLOB_SCHEMA = "arsenal-policy-blob/1"
SNAPSHOT_SCHEMA = "arsenal-policy-snapshot/1"
SCOPE_SCHEMA = "arsenal-scope-snapshot/1"

COMPLETE = "complete"
PARTIAL = "partial"
COMPLETENESS = (COMPLETE, PARTIAL)

PUBLIC = "public"
AUTHENTICATED = "authenticated"
VISIBILITY = (PUBLIC, AUTHENTICATED)

# A credential is not a label. These are the shapes that are refused rather than
# stored: a bearer value, a JWT, or anything long enough to be a key.
_TOKEN_SHAPES = (
    re.compile(r"(?i)^(bearer|basic|token)\s+\S+"),
    re.compile(r"^eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\."),
)
MAX_ACCOUNT_LABEL = 64


class SnapshotError(ValueError):
    """This snapshot would store something it must not, or claim more than it read."""


def _check_account(account: Optional[str]) -> Optional[str]:
    if account is None:
        return None
    if not isinstance(account, str) or not account.strip():
        raise SnapshotError("an account label is a non-empty string, or nothing")
    label = account.strip()
    if len(label) > MAX_ACCOUNT_LABEL:
        raise SnapshotError("an account label is a label, not a credential")
    for shape in _TOKEN_SHAPES:
        if shape.search(label):
            raise SnapshotError("a token is never stored in a snapshot")
    return label


def blob(text: str) -> Dict[str, Any]:
    """The text, once, addressed by its hash. The same text returns the same record."""
    if not isinstance(text, str):
        raise SnapshotError("a policy blob is text")
    raw = text.encode("utf-8")
    return {"schema": BLOB_SCHEMA, "hash": canonical.hash_bytes(raw),
            "bytes": len(raw), "text": text}


def read_blob(record: Dict[str, Any]) -> str:
    text = (record or {}).get("text")
    if not isinstance(text, str):
        raise SnapshotError("this record carries no text")
    if record.get("hash") != canonical.hash_bytes(text.encode("utf-8")):
        raise SnapshotError("the blob's hash does not cover its text")
    return text


def snapshot(blob_record: Dict[str, Any], *, program: str, source: str,
             read_at: str, reader: str, completeness: str = COMPLETE,
             visibility: str = PUBLIC, account: Optional[str] = None) -> Dict[str, Any]:
    """One reading of one policy text, with the provenance a hash alone loses."""
    if completeness not in COMPLETENESS:
        raise SnapshotError("completeness is one of %s" % ", ".join(COMPLETENESS))
    if visibility not in VISIBILITY:
        raise SnapshotError("visibility is one of %s" % ", ".join(VISIBILITY))
    text = read_blob(blob_record)
    record = {
        "schema": SNAPSHOT_SCHEMA,
        "blob": blob_record["hash"],
        "blob_bytes": blob_record.get("bytes"),
        "program": program,
        "source": source,
        "read_at": read_at,
        "reader": reader,
        "completeness": completeness,
        "visibility": visibility,
        "account": _check_account(account),
        "text_sha256": canonical.hash_bytes(text.encode("utf-8")),
    }
    record["snapshot_id"] = canonical.digest(
        {key: value for key, value in record.items() if key != "snapshot_id"})
    return record


def scope_snapshot(assets: Iterable[Any], *, program: str, source: str,
                   read_at: str, reader: str, pages_read: int,
                   complete: bool, visibility: str = PUBLIC,
                   account: Optional[str] = None,
                   out_of_scope: Iterable[Any] = ()) -> Dict[str, Any]:
    """A scope list as it was read, with how much of it was read."""
    if visibility not in VISIBILITY:
        raise SnapshotError("visibility is one of %s" % ", ".join(VISIBILITY))
    assets = list(assets or [])
    record = {
        "schema": SCOPE_SCHEMA,
        "program": program,
        "source": source,
        "read_at": read_at,
        "reader": reader,
        "pages_read": int(pages_read),
        "completeness": COMPLETE if complete else PARTIAL,
        "visibility": visibility,
        "account": _check_account(account),
        "assets_hash": canonical.digest(list(assets)),
        "out_of_scope_hash": canonical.digest(list(out_of_scope or [])),
        "asset_count": len(assets),
    }
    record["snapshot_id"] = canonical.digest(
        {key: value for key, value in record.items() if key != "snapshot_id"})
    return record


def verify(record: Any, blobs: Optional[Dict[str, Dict[str, Any]]] = None) -> List[str]:
    problems: List[str] = []
    if not isinstance(record, dict):
        return ["a snapshot is a mapping"]
    schema = record.get("schema")
    if schema not in (SNAPSHOT_SCHEMA, SCOPE_SCHEMA):
        problems.append("the schema %r is not a snapshot" % (schema,))
        return problems
    body = {key: value for key, value in record.items() if key != "snapshot_id"}
    if record.get("snapshot_id") != canonical.digest(body):
        problems.append("the snapshot id covers its own contents")
    if record.get("visibility") not in VISIBILITY:
        problems.append("the visibility is one of %s" % ", ".join(VISIBILITY))
    try:
        _check_account(record.get("account"))
    except SnapshotError as exc:
        problems.append(str(exc))
    if schema == SNAPSHOT_SCHEMA:
        if record.get("completeness") not in COMPLETENESS:
            problems.append("the completeness is one of %s" % ", ".join(COMPLETENESS))
        if blobs is not None:
            stored = blobs.get(record.get("blob"))
            if stored is None:
                problems.append("the blob this snapshot read is not stored")
            elif stored.get("hash") != record.get("text_sha256"):
                problems.append("the snapshot's text hash is the blob it read")
    if schema == SCOPE_SCHEMA:
        if not isinstance(record.get("pages_read"), int) or record["pages_read"] < 0:
            problems.append("a scope snapshot counts the pages it read")
        if record.get("completeness") not in COMPLETENESS:
            problems.append("a scope snapshot says whether it read all of it")
    return problems
