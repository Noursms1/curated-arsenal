# -*- coding: utf-8 -*-
"""The two attestations a run stands on, and what makes each one drop.

The gate before a run is not a compliance form. It is the operator saying, in
their own words, who they are, which program they are about to put traffic on,
and which version of that program's rules they read. Asking it before every run
turned it into a button press and stopped the hunt; asking it never would leave
the traffic unattested. So it is asked once per operator per version, in two
layers:

  platform  once per operator, per version of the code of conduct. The version
            is the digest of the conduct text this build carries, so a new
            retrieval or a reworded bullet drops it for every program at once.
  program   once per operator, per program, over three things kept apart - the
            program's policy, its automation rules, and its scope. Any one of
            them changing drops that program's attestation and no other.

Two rules this module is built around, both learned the hard way.

A digest over a source nobody can read again certifies itself. The conduct text
comes from a page, and a program's policy comes from an API this deployment
cannot reach from its own egress, so six months from now the digest cannot be
recomputed from the source. Every record therefore stores the material it was
taken over - compressed, in the record - and the digest is verifiable offline by
anyone holding the record.

A digest that fires on a reordered JSON object teaches the operator to click
through the drop. The canonical form is the one this repository already uses for
"the same request" (engine/idempotency.digest_of): json.dumps with sorted keys,
fixed separators and UTF-8. The material is projected to an explicit field list
first, so a field the platform adds next month does not move it; text is NFC
normalised with LF line endings and no trailing newline; scope rows are sorted
and an empty list stays []. Two tests hold those down.

The store is the deployment's own state store. A store that cannot be written is
not a reason to let the run through: `StoreUnavailable` is raised, and the caller
refuses the run saying the store is down. That refusal is the only thing between
this design and a gate that quietly stops existing when Redis has a bad minute.

What the owner of a key may read back about their own attestation is three facts
and no more (``Attestations.standing``): whether a run has stood on it, the
version it was attested at, and when it was made. The run leaves that fact where
the run is recorded, not where the gate passes, so an attestation that admitted a
run which then failed does not read as used.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import unicodedata
import zlib
from typing import Any, Dict, List, Optional

from engine import access

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config", "intigriti.json")
DOC_KEY = "attestations"

PLATFORM = "platform"
PROGRAM = "program"
LAYERS = (PLATFORM, PROGRAM)

VALID = "valid"
MISSING = "missing"
CHANGED = "changed"

PROGRAM_PARTS = ("policy", "automation", "scope")

#: What a run leaves on the record it stood on. One field, set by ``mark_run``,
#: cleared by the next attestation because a new version has not been run on.
RUN_STAMP = "last_run_at"


class StoreUnavailable(Exception):
    """The store could not be read or written, so no attestation can be proven."""


# ----------------------------------------------------------------- canonical
def _text(value: Any) -> str:
    """Text as it is hashed: NFC, LF endings, no trailing newline."""
    text = unicodedata.normalize("NFC", str(value or ""))
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")


def canonical(value: Any) -> bytes:
    """The canonical form, the same rule engine/idempotency.digest_of uses."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest_of(material: Any) -> str:
    return hashlib.sha256(canonical(material)).hexdigest()


# ------------------------------------------------------------------ platform
def code_material(config_path: str = CONFIG_PATH) -> Dict[str, Any]:
    """The conduct text this build carries, projected to what the operator read."""
    with open(config_path, "r", encoding="utf-8-sig") as handle:
        config = json.load(handle)
    conduct = config.get("code_of_conduct") or {}
    sources = (config.get("sources") or {}).get("code_of_conduct") or {}
    return {
        "source": {"url": _text(sources.get("url")), "retrieved": _text(sources.get("retrieved"))},
        "section": _text(conduct.get("ai_section")),
        "opening": _text(conduct.get("ai_section_opening")),
        "bullets": [
            {"id": _text(item.get("id")), "text": _text(item.get("text")),
             "gate": _text(item.get("gate"))}
            for item in conduct.get("ai_bullets") or []
        ],
        "sanctions": _text((conduct.get("sanctions") or {}).get("quote")),
    }


def code_version(config_path: str = CONFIG_PATH) -> str:
    return digest_of(code_material(config_path))


# ------------------------------------------------------------------- program
def program_material(*, policy: str, automation: Dict[str, Any],
                     scope: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The three things the operator read, projected to a fixed field list."""
    rows = []
    for row in scope or []:
        if not isinstance(row, dict):
            continue
        rows.append({
            "type": _text(row.get("type")),
            "endpoint": _text(row.get("endpoint") or row.get("value")),
            "in_scope": bool(row.get("in_scope", True)),
        })
    rows.sort(key=lambda item: (item["type"], item["endpoint"], item["in_scope"]))
    rate = automation.get("rate")
    return {
        "policy": _text(policy),
        "automation": {
            "sentence": _text(automation.get("sentence")),
            "rate": _text(rate) if rate is not None else "",
            "header": _text(automation.get("header")),
        },
        "scope": rows,
    }


def program_version(material: Dict[str, Any]) -> str:
    return digest_of(material)


def changed_parts(stored: Dict[str, Any], current: Dict[str, Any]) -> List[str]:
    """Which of the three moved: named, so the refusal can say why it asks again."""
    stored = stored if isinstance(stored, dict) else {}
    current = current if isinstance(current, dict) else {}
    return [part for part in PROGRAM_PARTS
            if digest_of(stored.get(part)) != digest_of(current.get(part))]


# --------------------------------------------------------------------- store
def store_from_env():
    """The deployment's store, under a document key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:%s" % (base.prefix, DOC_KEY))
    return access.FileStateStore(base.path + ".%s.json" % DOC_KEY)


class Attestations:
    """Records of who attested to what, and whether a run may stand on one."""

    def __init__(self, store=None):
        self._store = store

    @property
    def store(self):
        if self._store is None:
            self._store = store_from_env()
        return self._store

    # -- document ---------------------------------------------------------
    def _load(self) -> Dict[str, Any]:
        try:
            doc = self.store.load_doc()
        except Exception as exc:  # noqa: BLE001 - any store failure is the same fact
            raise StoreUnavailable("the attestation store could not be read: %s" % exc)
        doc = doc if isinstance(doc, dict) else {}
        doc.setdefault("records", {})
        return doc

    def _save(self, doc: Dict[str, Any]) -> None:
        try:
            self.store.save_doc(doc)
        except Exception as exc:  # noqa: BLE001
            raise StoreUnavailable("the attestation store could not be written: %s" % exc)

    @staticmethod
    def key(operator: str, layer: str, program: Optional[str] = None) -> str:
        operator = _text(operator) or "unknown"
        if layer == PLATFORM:
            return "%s|%s" % (layer, operator)
        return "%s|%s|%s" % (layer, operator, _text(program))

    # -- record -----------------------------------------------------------
    def record(self, *, operator: str, layer: str, answers: Dict[str, Any],
               material: Dict[str, Any], program: Optional[str] = None,
               source: Optional[Dict[str, Any]] = None,
               made_at: Optional[str] = None) -> Dict[str, Any]:
        """Write one attestation: who, what version, the answers, and the material.

        The record replaces whatever was there, including the stamp a run left:
        a new version of the material has not been run on yet, and carrying the
        old stamp forward would tell the operator a run had used what they had
        just attested to.
        """
        if layer not in LAYERS:
            raise ValueError("unknown attestation layer: %s" % layer)
        version = digest_of(material)
        entry = {
            "operator": _text(operator),
            "layer": layer,
            "program": _text(program) if program else None,
            "version": version,
            "answers": {key: answers.get(key) for key in sorted(answers or {})},
            "made_at": made_at or _now(),
            "source": {key: _text(value) for key, value in sorted((source or {}).items())},
            # The material the digest was taken over, so the digest can be
            # recomputed offline after the source is gone.
            "material_sha256": version,
            "material_zlib_b64": base64.b64encode(
                zlib.compress(canonical(material), 9)).decode("ascii"),
        }
        doc = self._load()
        doc["records"][self.key(operator, layer, program)] = entry
        self._save(doc)
        return entry

    def get(self, *, operator: str, layer: str,
            program: Optional[str] = None) -> Optional[Dict[str, Any]]:
        return (self._load().get("records") or {}).get(self.key(operator, layer, program))

    # -- a run standing on a record ---------------------------------------
    def mark_run(self, *, operator: str, program: str,
                 at: Optional[str] = None) -> Optional[str]:
        """Stamp the record a run just stood on, and say when.

        The stamp is the only thing that lets the owner of a key ask, without a
        browser and without the admin secret, whether their attestation has been
        used. It never creates a record: a run cannot bring an attestation into
        being, and a program this operator never attested must not start looking
        attested because a run passed near it.

        A store that cannot be written is not a reason to fail the run the
        attestation has already admitted, so a failed stamp returns None and the
        run goes on.
        """
        try:
            doc = self._load()
        except StoreUnavailable:
            return None
        entry = (doc.get("records") or {}).get(self.key(operator, PROGRAM, program))
        if not isinstance(entry, dict):
            return None
        stamp = at or _now()
        entry[RUN_STAMP] = stamp
        try:
            self._save(doc)
        except StoreUnavailable:
            return None
        return stamp

    def standing(self, *, operator: str, program: str) -> Dict[str, Any]:
        """The three facts a key may read about its own program's attestation.

        Whether a run has stood on it, the version it was attested at, and when
        it was made. Nothing else is here on purpose: not who attested, not what
        a run found, not which targets it touched, and not how many runs there
        were. A program this operator never attested answers no to all three,
        which is the same answer as an attestation no run has used, and says
        nothing about anyone else's.
        """
        record = self.get(operator=operator, layer=PROGRAM, program=program)
        if not record:
            return {"ran": False, "version": None, "since": None}
        return {
            "ran": bool(record.get(RUN_STAMP)),
            "version": record.get("version") or None,
            "since": record.get("made_at") or None,
        }

    # -- check ------------------------------------------------------------
    def check(self, *, operator: str, program: str,
              program_material_current: Dict[str, Any],
              code_material_current: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Whether a run on this program may stand on this operator's attestations."""
        code_material_current = code_material_current or code_material()
        doc = self._load()
        records = doc.get("records") or {}

        platform = records.get(self.key(operator, PLATFORM))
        if not platform:
            return {"status": MISSING, "layer": PLATFORM, "reason": "platform_not_attested",
                    "sentence": "The code of conduct has not been attested for this operator."}
        if platform.get("version") != digest_of(code_material_current):
            return {"status": CHANGED, "layer": PLATFORM, "reason": "code_version_changed",
                    "sentence": "The code of conduct this build carries has changed since it "
                                "was attested, so the attestation no longer covers it.",
                    "changed": ["code_of_conduct"]}

        record = records.get(self.key(operator, PROGRAM, program))
        if not record:
            return {"status": MISSING, "layer": PROGRAM, "reason": "program_not_attested",
                    "sentence": "This program has not been attested for this operator."}
        stored = _material_of(record)
        moved = changed_parts(stored, program_material_current)
        if moved:
            return {"status": CHANGED, "layer": PROGRAM, "reason": "program_material_changed",
                    "changed": moved,
                    "sentence": "The program's %s changed since it was attested, so the "
                                "attestation no longer covers it." % _and(moved)}
        return {"status": VALID, "layer": PROGRAM, "reason": "attested",
                "sentence": "Attested by this operator for this program at this version.",
                "platform": platform, "program": record}


def _material_of(record: Dict[str, Any]) -> Dict[str, Any]:
    blob = record.get("material_zlib_b64")
    if not blob:
        return {}
    try:
        return json.loads(zlib.decompress(base64.b64decode(blob)).decode("utf-8"))
    except (ValueError, zlib.error):
        return {}


def _and(parts: List[str]) -> str:
    parts = [str(part) for part in parts]
    if len(parts) <= 1:
        return parts[0] if parts else "rules"
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def _now() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
