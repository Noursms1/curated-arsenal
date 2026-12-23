# -*- coding: utf-8 -*-
"""One byte string per record, so a hash means the same thing to every reader.

A hash is evidence only if two people hashing the same record get the same
bytes. JSON does not promise that: key order follows insertion, whitespace
follows the writer, and two encoders disagree about both. So every record this
package hashes is hashed here, over one canonical form - keys sorted, no
insignificant whitespace, UTF-8, no NaN - and a value that has no canonical form
is refused rather than encoded by a rule nobody wrote down.

The digest carries its algorithm in the string (``sha256:...``), so a record
that quotes a hash says what produced it. A bare hex string in a document is a
hash whose algorithm the reader has to assume.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

SCHEMA = "arsenal-canonical/1"
PREFIX = "sha256:"


class NotCanonical(ValueError):
    """This value has no canonical form, so it cannot be hashed honestly."""


def canonical_bytes(value: Any) -> bytes:
    """The one encoding: sorted keys, no spaces, UTF-8, no NaN."""
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise NotCanonical("this value has no canonical form: %s" % exc)
    return text.encode("utf-8")


def hash_bytes(data: bytes) -> str:
    return PREFIX + hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    return hash_bytes(canonical_bytes(value))


def is_digest(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith(PREFIX):
        return False
    body = value[len(PREFIX):]
    return len(body) == 64 and all(c in "0123456789abcdef" for c in body)


def short(value: Optional[str], length: int = 12) -> str:
    """The first characters of a digest, for a name a person reads."""
    if not isinstance(value, str):
        return ""
    body = value[len(PREFIX):] if value.startswith(PREFIX) else value
    return body[:length]
