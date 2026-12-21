# -*- coding: utf-8 -*-
"""Artefact identity: the second step, on the stored copy, with its own caps.

The web server stores and forwards an artefact and does not open it
(engine/artefacts.py). This module is the opening, and it is deliberately a
different step: it reads the stored copy, never the request body, and it runs
with a byte cap, a time cap and a bounded parse. It does not run in the request
handler that received the upload.

Three outcomes, and the difference between them is the point:

* `ok` - the package, the version and, where it could be read, the signing
  certificate fingerprint.
* `cannot_determine` - the bytes are stored and the parser refused them, ran out
  of budget, or the container does not carry the field. A parse failure is not a
  rejected upload: the artefact is in quarantine and the run may proceed only on
  an explicitly weaker basis, with the bundle saying so.
* `not_applicable` - a file type that has no identity fields to read.

Nothing here trusts the artefact to be small or well formed. The container is
read through a bounded reader, the manifest through a decoder with its own
budgets, and a malformed input ends in a named reason rather than an exception
that reaches the caller.
"""
from __future__ import annotations

import hashlib
import io
import struct
import time
import zipfile
from typing import Any, Dict, Optional

from engine import artefacts
from engine import signing as signing_proof

# The copy that may be read for identity. An artefact larger than this is not
# refused at intake (the intake cap is separate); it simply cannot be identified
# without more budget than this step is allowed to spend.
MAX_IDENTITY_BYTES = 16 * 1024 * 1024
MAX_IDENTITY_SECONDS = 5.0
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_ENTRIES_SCANNED = 4096

NO_INDEX = 0xFFFFFFFF
CHUNK_XML, CHUNK_STRINGS, NODE_START, NODE_END = 0x0003, 0x0001, 0x0102, 0x0103
TYPE_STRING, TYPE_INT_DEC, TYPE_INT_HEX = 0x03, 0x10, 0x11
SIG_BLOCK_MAGIC = b"APK Sig Block 42"
ANDROID_NS = "http://schemas.android.com/apk/res/android"


class _Budget:
    """A wall-clock budget the parse checks between steps.

    A single regex or a C parser cannot be pre-empted, so the budget is checked
    where this module can check it, and the byte caps are what bound the work
    inside one call.
    """

    def __init__(self, seconds: float):
        self.started = time.monotonic()
        self.seconds = seconds

    def check(self) -> None:
        if time.monotonic() - self.started > self.seconds:
            raise ValueError("identity budget exceeded")

    def elapsed_ms(self) -> int:
        return int((time.monotonic() - self.started) * 1000)


def _chunk(data: bytes, offset: int, limit: int):
    if offset + 8 > limit:
        raise ValueError("truncated chunk header")
    tag, header, size = struct.unpack_from("<HHI", data, offset)
    if header < 8 or header > size or offset + size > limit:
        raise ValueError("invalid chunk bounds")
    return tag, offset + header, offset + size


def _string_length(data: bytes, offset: int, end: int, utf8: bool):
    width, high, shift, fmt = (1, 0x80, 8, "<B") if utf8 else (2, 0x8000, 16, "<H")
    if offset + width > end:
        raise ValueError("truncated string length")
    head = struct.unpack_from(fmt, data, offset)[0]
    offset += width
    if head & high:
        if offset + width > end:
            raise ValueError("truncated long string length")
        tail = struct.unpack_from(fmt, data, offset)[0]
        offset += width
        head = ((head & (high - 1)) << shift) | tail
    return head, offset


def _string_pool(data: bytes, start: int, body: int, end: int, budget: _Budget):
    if body - start < 28:
        raise ValueError("invalid string pool header")
    count, styles, flags, strings_start, styles_start = struct.unpack_from("<5I", data, start + 8)
    strings = start + strings_start
    text_end = start + styles_start if styles_start else end
    if count > 50_000 or body + 4 * (count + styles) > strings or not strings <= text_end <= end:
        raise ValueError("invalid string pool bounds")
    utf8 = bool(flags & 0x100)
    cache: Dict[int, str] = {}
    decode_budget = 4 * len(data)

    def read(index: int) -> Optional[str]:
        nonlocal decode_budget
        if index == NO_INDEX:
            return None
        if index >= count:
            raise ValueError("invalid string index")
        budget.check()
        offset = strings + struct.unpack_from("<I", data, body + 4 * index)[0]
        if offset in cache:
            return cache[offset]
        units, position = _string_length(data, offset, text_end, utf8)
        if utf8:
            size, position = _string_length(data, position, text_end, utf8)
            terminator, encoding = b"\0", "utf-8"
        else:
            size, terminator, encoding = 2 * units, b"\0\0", "utf-16le"
        stop = position + size
        if stop + len(terminator) > text_end or data[stop:stop + len(terminator)] != terminator:
            raise ValueError("invalid string bounds")
        if size > decode_budget:
            raise ValueError("string decode budget exceeded")
        decode_budget -= size
        cache[offset] = data[position:stop].decode(encoding, "replace")
        return cache[offset]

    return read


def _attributes(data: bytes, body: int, end: int, strings, budget: _Budget) -> Dict[str, Any]:
    """The attributes of one element, keyed by local name, with their values."""
    if body + 20 > end:
        raise ValueError("truncated element")
    start, stride, count = struct.unpack_from("<HHH", data, body + 8)
    if start < 20 or stride < 20 or body + start + stride * count > end or count > 4096:
        raise ValueError("invalid attribute table")
    out: Dict[str, Any] = {}
    for index in range(count):
        budget.check()
        base = body + start + index * stride
        _ns, name, raw = struct.unpack_from("<III", data, base)
        _size, _res0, value_type, value = struct.unpack_from("<HBBI", data, base + 12)
        key = strings(name)
        if not key:
            continue
        if raw != NO_INDEX:
            out[key] = strings(raw)
        elif value_type == TYPE_STRING:
            out[key] = strings(value)
        elif value_type in (TYPE_INT_DEC, TYPE_INT_HEX):
            out[key] = value
        else:
            out[key] = value
    return out


def read_manifest(data: bytes, budget: _Budget) -> Dict[str, Any]:
    """The `<manifest>` element's attributes from compiled Android XML.

    Only what identity needs is decoded: the string pool and the first element.
    The catalogue tool carries a fuller decoder; this one exists separately
    because it runs in the app process on untrusted bytes and has to hold its own
    budgets rather than inherit a tool's.
    """
    tag, offset, limit = _chunk(data, 0, len(data))
    if tag != CHUNK_XML or limit != len(data):
        raise ValueError("not Android binary XML")
    strings = None
    while offset < limit:
        budget.check()
        tag, body, end = _chunk(data, offset, limit)
        if tag == CHUNK_STRINGS:
            if strings is not None:
                raise ValueError("multiple string pools")
            strings = _string_pool(data, offset, body, end, budget)
        elif tag == NODE_START:
            if strings is None:
                raise ValueError("element before string pool")
            if body + 8 > end:
                raise ValueError("truncated element name")
            ns, name = struct.unpack_from("<II", data, body)
            local = strings(name)
            if local != "manifest":
                raise ValueError("first element is %r, not manifest" % (local,))
            attributes = _attributes(data, body, end, strings, budget)
            return {
                "package": attributes.get("package"),
                "version_name": attributes.get("versionName"),
                "version_code": attributes.get("versionCode"),
                "namespace": strings(ns),
            }
        offset = end
    raise ValueError("no manifest element")


def _certificate_fingerprint(blob: bytes) -> Dict[str, Any]:
    """The certificate in a v1 PKCS#7 signature file, as an observation only.

    This digest is not a fingerprint binding may use. A file under `META-INF/`
    can be copied from another APK and attached to this one, and reading a
    certificate out of it does not prove that this archive was signed with that
    certificate. The digest is kept because it is useful to a reader, and it is
    named for what it is; the verified fingerprint comes from the analysis plane
    (engine/signing.py), which verifies the signature over the whole file.
    """
    unverified = {
        "scheme": "v1",
        "certificate_sha256": None,
        "verified": False,
        "reason": "signing_not_verified",
    }
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.serialization import pkcs7
    except ImportError:
        unverified["reason"] = "pkcs7_parser_unavailable"
        return unverified
    try:
        certificates = pkcs7.load_der_pkcs7_certificates(blob)
    except Exception:  # noqa: BLE001 - any parser refusal is the same outcome
        unverified["reason"] = "signature_file_not_parsed"
        return unverified
    if not certificates:
        unverified["reason"] = "no_certificate_in_signature"
        return unverified
    first = certificates[0].public_bytes(serialization.Encoding.DER)
    unverified["extracted_certificate_sha256"] = hashlib.sha256(first).hexdigest()
    return unverified


def _signing(data: bytes, archive: zipfile.ZipFile, names, budget: _Budget) -> Dict[str, Any]:
    for name in names:
        if not name.startswith("META-INF/") or not name.upper().endswith((".RSA", ".DSA", ".EC")):
            continue
        budget.check()
        info = archive.getinfo(name)
        if info.file_size > MAX_MANIFEST_BYTES:
            return {"scheme": "v1", "certificate_sha256": None, "reason": "signature_file_too_large"}
        with archive.open(info) as handle:
            blob = handle.read(MAX_MANIFEST_BYTES + 1)
        if len(blob) > MAX_MANIFEST_BYTES:
            return {"scheme": "v1", "certificate_sha256": None, "reason": "signature_file_too_large"}
        return _certificate_fingerprint(blob)
    if SIG_BLOCK_MAGIC in data:
        # A v2 or v3 signature is not a file in the archive: the certificate is
        # inside the signing block, and this build does not read it out of there.
        # Reading it would not prove it signed this file, so the identity comes
        # from the analysis plane's verifier or it is not established at all.
        return {"scheme": "v2_or_later", "certificate_sha256": None, "verified": False,
                "reason": "signing_not_verified"}
    return {"scheme": "none", "certificate_sha256": None, "verified": False,
            "reason": "no_signature_found"}


def extract(record: Dict[str, Any], *, provider: Optional[artefacts.StorageProvider] = None,
            proof: Optional[Dict[str, Any]] = None,
            max_bytes: int = MAX_IDENTITY_BYTES,
            max_seconds: float = MAX_IDENTITY_SECONDS) -> Dict[str, Any]:
    """Read the stored copy and return the identity, or say why it cannot.

    Never raises for a bad artefact: a refusal by the parser is an outcome with a
    reason, because the upload was accepted and the record has to stay honest
    about what is known and what is not.
    """
    budget = _Budget(max_seconds)
    base = {
        "state": "cannot_determine",
        "reason": None,
        "package": None,
        "version_name": None,
        "version_code": None,
        "signing": None,
        "detected_type": record.get("detected_type"),
        "artefact_sha256": record.get("sha256"),
        "limits": {"max_bytes": max_bytes, "max_seconds": max_seconds},
    }
    if record.get("detected_type") not in ("apk_or_zip",):
        base["state"] = "not_applicable"
        base["reason"] = "no_identity_fields_for_this_type"
        return base
    if int(record.get("size") or 0) > max_bytes:
        base["reason"] = "artefact_over_identity_budget"
        return base
    try:
        provider = provider or artefacts.storage_from_env()
        data = provider.get(record.get("area") or artefacts.QUARANTINE,
                            record.get("stored_key") or record.get("sha256"))
    except artefacts.ArtefactError as exc:
        base["reason"] = exc.code
        return base
    if hashlib.sha256(data).hexdigest() != record.get("sha256"):
        # The stored copy is not the artefact that was received. That is a
        # failure of the store, not of the artefact, and it is not a parse error.
        base["reason"] = "stored_copy_hash_mismatch"
        return base
    base["read_bytes"] = len(data)
    try:
        budget.check()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()[:MAX_ENTRIES_SCANNED]
            if "AndroidManifest.xml" not in names:
                base["reason"] = "no_manifest_in_archive"
                return base
            info = archive.getinfo("AndroidManifest.xml")
            if info.file_size > MAX_MANIFEST_BYTES:
                base["reason"] = "manifest_over_budget"
                return base
            with archive.open(info) as handle:
                manifest = handle.read(MAX_MANIFEST_BYTES + 1)
            if len(manifest) > MAX_MANIFEST_BYTES:
                base["reason"] = "manifest_over_budget"
                return base
            budget.check()
            fields = read_manifest(manifest, budget)
            signing = _signing(data, archive, names, budget)
    except zipfile.BadZipFile:
        base["reason"] = "not_a_zip_archive"
        return base
    except ValueError as exc:
        base["reason"] = "manifest_not_parsed: %s" % exc
        return base
    # The verified signing identity, when the analysis plane sent a proof for
    # these exact bytes. A proof about a different file is refused inside
    # verify_proof, and the refusal is carried as the reason rather than dropped.
    if proof is not None:
        established = signing_proof.verify_proof(proof, record)
        if established.get("state") == "verified":
            signing = signing_proof.identity_block(established)
        else:
            signing = {
                "scheme": (signing or {}).get("scheme") or "v2_or_later",
                "certificate_sha256": None,
                "verified": False,
                "reason": established.get("reason") or "signing_not_verified",
                "proof_apk_sha256": established.get("proof_apk_sha256"),
            }
    base.update(
        state="ok" if fields.get("package") else "cannot_determine",
        reason=None if fields.get("package") else "manifest_has_no_package",
        package=fields.get("package"),
        version_name=fields.get("version_name"),
        version_code=fields.get("version_code"),
        signing=signing,
        elapsed_ms=budget.elapsed_ms(),
    )
    return base
