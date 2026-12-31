"""Prove where an APK came from, from the file alone: whose key signed it, whether the signature covers these exact bytes, and whether that signer is the vendor the run expects.

A package obtained from a mirror is a claim about an app, and the claim is the
mirror's. Two things decide whether the claim survives: the vendor's signature
has to verify against the package as it sits on disk, and the signer's identity
has to be the vendor the program names. Neither is a judgement a person should
make by reading a listing page, so both are made here:

  * every signature scheme in the container - the v1 files in META-INF, the
    APK Signing Block's v2 and v3 blocks - is read and verified: the v1 manifest
    digest of every entry against the entry's own bytes, the v1 CERT.SF against
    the manifest, the v1 PKCS#7 signature against CERT.SF, and the v2/v3
    chunked content digest and signature against the file's own sections;
  * each signer's certificate is parsed and fingerprinted, so "CN=Coinbase,
    Inc." is a string beside a sha256 rather than a string alone;
  * the expected identity, the published hash and the expected package name are
    compared when the caller gives them, and the verdict is `proven` only when
    the signature verifies over these bytes and every comparison the caller
    asked for holds;
  * the ways a repack shows itself are named: entries present in the archive
    and absent from the signed manifest, a v1 signer that disagrees with the
    v2/v3 signer, a digest that does not match, a hash the source published
    that the file does not have.

Nothing is installed, unpacked or executed, and nothing is sent: the file on
disk is the whole input.

Declared limits: zero network requests and one local file; RSA PKCS#1 v1.5
signatures are verified and other algorithms are refused by name rather than
reported as verified; v3 proof-of-rotation and source-stamp blocks are parsed
for presence and not validated as lineage; a certificate is read as bytes, so
expiry and chain are reported and not judged; and a verified signature proves
the bytes, not that the build is safe.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import struct
import sys
import zipfile

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports; the insert is for a caller that runs the file directly.
import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402
import android_manifest_audit as manifest_audit  # noqa: E402

REFUSAL_CLASSES = (
    "not_a_local_file",
    "not_an_apk",
    "too_large",
    "unreadable",
    "signature_malformed",
    "signature_algorithm_unsupported",
    "stage_forbidden_by_policy",
    "stage_silent_in_policy",
)

APK_LIMIT = 512 * 1024 * 1024
CHUNK = 1024 * 1024
SIG_BLOCK_MAGIC = b"APK Sig Block 42"
SCHEME_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1", 0x2B09189E: "source_stamp"}
ENTRY_SAMPLE = 50
FULL_DOCUMENT_PREFIX = "apk_provenance-full-"

HASH_OIDS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
# The DER prefix each hash carries inside an RSA PKCS#1 v1.5 signature. The
# recovered block is compared whole against this, which is what makes the check
# strict: a permissive "does it end with the digest" comparison is the shape a
# forged signature exploits.
DIGEST_INFO = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
SIGNATURE_ALGOS = {
    0x0101: ("rsa-pss", "sha256"),
    0x0102: ("rsa-pss", "sha512"),
    0x0103: ("rsa-pkcs1", "sha256"),
    0x0104: ("rsa-pkcs1", "sha512"),
    0x0201: ("ecdsa", "sha256"),
    0x0202: ("ecdsa", "sha512"),
    0x0301: ("dsa", "sha256"),
    0x0421: ("verity-rsa", "sha256"),
    0x0423: ("verity-ecdsa", "sha256"),
    0x0425: ("verity-dsa", "sha256"),
}
RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
EC_PUBLIC_KEY = "1.2.840.10045.2.1"
SIGNED_DATA_OID = "1.2.840.113549.1.7.2"
MESSAGE_DIGEST_OID = "1.2.840.113549.1.9.4"
# The signature files a v1 signature consists of, and the entries that are the
# signature rather than being covered by it.
V1_SIGNATURE_NAMES = re.compile(r"^META-INF/[^/]+\.(RSA|DSA|EC)$", re.IGNORECASE)
V1_NOT_COVERED = re.compile(r"^META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))$", re.IGNORECASE)
DIGEST_HEADER = re.compile(r"^(SHA-?1|SHA-?256|SHA-?384|SHA-?512)-Digest$", re.IGNORECASE)

# The four stages of the Android chain, and the record of what each program's
# policy says about them. The record is a file rather than a judgement because a
# stage refused for one program and permitted for another has to be the same
# answer for every run: `config/mobile_stages.json` holds the sentence each
# state rests on, and a stage with no sentence is refused as silent.
STAGES = ("discover", "unpack", "analyse", "produce")
POLICY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "config", "mobile_stages.json")


class Malformed(Exception):
    """A structure that does not parse. The class names what could not be read."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def _refuse(kind, detail):
    print(json.dumps({"tool": "apk_provenance", "status": "refused",
                      "refusal": kind, "detail": detail}, ensure_ascii=False))
    return 2


def load_policy():
    """The stage record, or None when the repository does not carry one."""
    try:
        with open(POLICY_PATH, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


# The states a stage record may carry and still let the stage run. `bounded` is
# here because it runs with a ceiling that travels in the result, and
# `offline_no_service_contact` because a stage that reads a package already in
# hand contacts no service: a policy clause about scanners against a service
# neither authorises it nor forbids it, so recording it as a permission would
# claim something the policy never gave.
STAGE_OPEN_STATES = (
    "permitted",
    "bounded",
    "not_governed",
    "offline",
    "offline_no_service_contact",
)

# A record that carries this field makes its package_ids the list a run is
# checked against. Records written before the field keep their old behaviour
# rather than being refused by a rule they never carried.
PACKAGE_LIST_ENFORCED = "package_list_enforced"


def policy_for(policy, program, stage):
    """The record of what the program's policy says about this stage."""
    if not policy or not program:
        return None
    record = (policy.get("programs") or {}).get(program)
    if record is None:
        return {"program": program, "stage": stage, "state": "unrecorded",
                "quote": None, "section": None, "source": None, "checked": None,
                "constraints": None, "basis_strength": None, "accepting_submissions": None,
                "note": "no policy record for this program; a stage with no recorded sentence is refused"}
    entry = (record.get("stages") or {}).get(stage) or {}
    return {
        "program": program,
        "stage": stage,
        "state": entry.get("state"),
        "quote": entry.get("quote"),
        "section": entry.get("section"),
        "note": entry.get("note"),
        # A bounded stage runs, and its ceiling travels in the result rather than
        # staying in the file: whoever reads the run sees what the proof was
        # allowed to do, not only that it was allowed.
        "constraints": entry.get("constraints"),
        "source": record.get("source"),
        "checked": record.get("checked"),
        "basis_strength": record.get("basis_strength"),
        "accepting_submissions": record.get("accepting_submissions"),
    }


def policy_closed(record):
    """(class, detail) when the program is not accepting reports, else None.

    Asked before the stage: a program that is not accepting submissions cannot be
    hunted whatever its stage record says, so a permitted stage there is not an
    open door and must not read as one.
    """
    if not record or record.get("accepting_submissions") is not False:
        return None
    return ("program_not_accepting_submissions",
            "%s is not accepting submissions at this time, so no stage runs there"
            "%s" % (record.get("program"),
                     ("; " + record["note"]) if record.get("note") else ""))


def policy_refusal(record):
    """(class, detail) when the record does not permit the stage, else None.

    `bounded` is not a refusal. The policy sets a ceiling on what a proof may do
    while presupposing that a proof exists, so the stage proceeds and the ceiling
    is carried in the record. An unrecognised state is a refusal: a state this
    code does not know is not evidence that the stage may run.
    """
    if not record:
        return None
    state = record.get("state")
    if state in STAGE_OPEN_STATES:
        return None
    kind = "stage_forbidden_by_policy" if state == "forbidden" else "stage_silent_in_policy"
    if state == "forbidden":
        detail = "%s is forbidden for %s; the policy says: \"%s\"" % (
            record["stage"], record["program"], record.get("quote") or "")
    else:
        detail = ("%s is not addressed by %s's policy, so nothing permits it and it is refused as silent"
                  "%s" % (record["stage"], record["program"],
                           ("; " + record["note"]) if record.get("note") else ""))
    return kind, detail


def asset_refusal(policy, program, package):
    """(class, detail) when the package is not the asset the program lists.

    Asked only for a program whose record enforces its package list, and asked
    before the file is opened, so the refusal names the asset rather than the
    bytes. Three refusals live here: a package the record does not list (a
    similar name is not a substitute), a listed package the record marks
    non-production (the program's own text puts that class out of scope), and a
    listed package marked as documented experimental (out of scope even when it
    emits no experimental warning).
    """
    if not policy or not program:
        return None
    record = (policy.get("programs") or {}).get(program) or {}
    if not record.get(PACKAGE_LIST_ENFORCED):
        return None
    listed = record.get("package_ids") or []
    if not package:
        return ("package_not_named",
                "%s enforces its package list, so a run there has to name the package it is for; "
                "one of %d listed assets" % (program, len(listed)))
    wanted = package.strip().lower()
    for entry in listed:
        if (entry.get("id") or "").strip().lower() != wanted:
            continue
        if entry.get("production") is False:
            return ("asset_non_production_out_of_scope",
                    "%s is listed for %s as a non-production asset, and the program's own text puts "
                    "non-production assets out of scope%s"
                    % (package, program,
                       (": " + entry["evidence"]) if entry.get("evidence") else ""))
        if entry.get("documented_experimental") is True:
            return ("asset_documented_experimental_out_of_scope",
                    "%s is an asset their documentation calls experimental, which the program puts "
                    "out of scope even when it emits no experimental warning%s"
                    % (package, (": " + entry["evidence"]) if entry.get("evidence") else ""))
        return None
    return ("package_not_a_listed_asset",
            "%s is not one of the %d packages %s lists in scope, so it is not the asset this run is "
            "for; a package with a similar name is not a substitute"
            % (package, len(listed), program))


# ---------------------------------------------------------------------------
# ASN.1, as far as a certificate and a PKCS#7 block need it
# ---------------------------------------------------------------------------
def _tlv(blob, offset, limit):
    """One TLV: (tag, header_start, value_start, value_end, next)."""
    if offset + 2 > limit:
        raise Malformed("signature_malformed", "a TLV starts past the end of its container")
    start = offset
    tag = blob[offset]
    offset += 1
    first = blob[offset]
    offset += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise Malformed("signature_malformed", "indefinite length in a DER structure")
    else:
        count = first & 0x7F
        if count > 4 or offset + count > limit:
            raise Malformed("signature_malformed", "a DER length is longer than its container")
        length = int.from_bytes(blob[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > limit:
        raise Malformed("signature_malformed", "a DER value runs past the end of its container")
    return tag, start, offset, end, end


def _kids(blob, start, end):
    out = []
    offset = start
    while offset < end:
        item = _tlv(blob, offset, end)
        out.append(item)
        offset = item[4]
    return out


def _oid(blob, start, end):
    if start >= end:
        return ""
    first = blob[start]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in blob[start + 1:end]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _int(blob, start, end):
    return int.from_bytes(blob[start:end], "big")


def _text(blob, start, end):
    return blob[start:end].decode("utf-8", "replace")


def _time_text(blob, start, end):
    raw = blob[start:end].decode("ascii", "replace").strip()
    if raw.endswith("Z") and len(raw) in (13, 15):
        year = raw[:2]
        year = ("20" if int(year) < 50 else "19") + year
        body = raw[2:-1]
        return "%s-%s-%sT%s:%s:%sZ" % (year, body[0:2], body[2:4], body[4:6], body[6:8], body[8:10])
    if raw.endswith("Z") and len(raw) == 15:
        return raw
    if raw.endswith("Z"):
        body = raw[:-1]
        return "%s-%s-%sT%s:%s:%sZ" % (body[0:4], body[4:6], body[6:8],
                                       body[8:10], body[10:12], body[12:14])
    return raw


def _name(blob, start, end):
    """An X.501 Name, as the attributes a person reads it by."""
    out = {}
    for _tag, _hs, set_start, set_end, _n in _kids(blob, start, end):
        for _tag2, _hs2, seq_start, seq_end, _n2 in _kids(blob, set_start, set_end):
            pair = _kids(blob, seq_start, seq_end)
            if len(pair) < 2:
                continue
            key = _oid(blob, pair[0][2], pair[0][3])
            value = _text(blob, pair[1][2], pair[1][3])
            out.setdefault({
                "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU",
                "2.5.4.6": "C", "2.5.4.5": "serialNumber",
            }.get(key, key), value)
    return out


def _fingerprint(blob, algorithm):
    digest = hashlib.new(algorithm, blob).hexdigest().lower()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def parse_certificate(der):
    """A certificate as the fields this tool reports, and its public key."""
    tag, hs, vs, ve, _n = _tlv(der, 0, len(der))
    if tag != 0x30:
        raise Malformed("signature_malformed", "a certificate is not a DER sequence")
    parts = _kids(der, vs, ve)
    if len(parts) < 3:
        raise Malformed("signature_malformed", "a certificate is missing its signed body")
    tbs = parts[0]
    fields = _kids(der, tbs[2], tbs[3])
    index = 0
    if fields and fields[0][0] == 0xA0:
        index = 1
    serial = _int(der, fields[index][2], fields[index][3])
    index += 2                      # serial, signature algorithm
    issuer = _name(der, fields[index][2], fields[index][3])
    index += 1
    validity = _kids(der, fields[index][2], fields[index][3])
    not_before = _time_text(der, validity[0][2], validity[0][3])
    not_after = _time_text(der, validity[1][2], validity[1][3])
    index += 1
    subject = _name(der, fields[index][2], fields[index][3])
    index += 1
    spki = _kids(der, fields[index][2], fields[index][3])
    algorithm = _kids(der, spki[0][2], spki[0][3])
    key_oid = _oid(der, algorithm[0][2], algorithm[0][3])
    key_bits = spki[1][3] - spki[1][2]
    record = {
        "sha256": _fingerprint(der, "sha256"),
        "sha1": _fingerprint(der, "sha1"),
        "subject": subject,
        "issuer": issuer,
        "serial": "%x" % serial,
        "not_before": not_before,
        "not_after": not_after,
        "self_issued": subject == issuer,
        "key": None,
        "public_key": None,
    }
    if key_oid == RSA_ENCRYPTION:
        body_start = spki[1][2] + 1                    # skip the unused-bits byte
        wrapper = _kids(der, body_start, spki[1][3])
        if not wrapper:
            raise Malformed("signature_malformed", "the public key bit string is empty")
        inner = _kids(der, wrapper[0][2], wrapper[0][3])
        if len(inner) < 2:
            raise Malformed("signature_malformed", "the RSA public key is missing its exponent")
        modulus = _int(der, inner[0][2], inner[0][3])
        exponent = _int(der, inner[1][2], inner[1][3])
        record["key"] = {"type": "RSA", "bits": modulus.bit_length()}
        record["public_key"] = ("RSA", modulus, exponent)
    elif key_oid == EC_PUBLIC_KEY:
        curve = _oid(der, algorithm[1][2], algorithm[1][3]) if len(algorithm) > 1 else ""
        record["key"] = {"type": "EC", "curve": curve, "bits": 0, "point_bytes": key_bits - 1}
    else:
        record["key"] = {"type": key_oid, "bits": key_bits}
    return record


# ---------------------------------------------------------------------------
# PKCS#1 v1.5, which is what an APK signature is in practice
# ---------------------------------------------------------------------------
def rsa_verify(public_key, signature, digest, hash_name):
    """Strict PKCS#1 v1.5 verification of `signature` over `digest`."""
    _kind, modulus, exponent = public_key
    if hash_name not in DIGEST_INFO:
        raise Malformed("signature_algorithm_unsupported",
                        "%s is not a hash this tool verifies" % hash_name)
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False, "the signature is %d bytes and the key is %d" % (len(signature), size)
    recovered = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
    wanted = DIGEST_INFO[hash_name] + digest
    padding = size - len(wanted) - 3
    if padding < 8:
        return False, "the key is too short for this digest"
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + wanted
    if recovered != expected:
        return False, "the recovered block is not a PKCS#1 v1.5 signature over this digest"
    return True, ""


def _digest(name, data):
    if name not in ("sha1", "sha256", "sha384", "sha512"):
        raise Malformed("signature_algorithm_unsupported",
                        "%s is not a hash this tool computes" % name)
    return hashlib.new(name, data).digest()


# ---------------------------------------------------------------------------
# PKCS#7 SignedData: the v1 signature file
# ---------------------------------------------------------------------------
def parse_pkcs7(der):
    tag, _hs, vs, ve, _n = _tlv(der, 0, len(der))
    if tag != 0x30:
        raise Malformed("signature_malformed", "the PKCS#7 block is not a sequence")
    content = _kids(der, vs, ve)
    if len(content) < 2 or _oid(der, content[0][2], content[0][3]) != SIGNED_DATA_OID:
        raise Malformed("signature_malformed", "the block is not PKCS#7 signedData")
    wrapper = _kids(der, content[1][2], content[1][3])
    if not wrapper:
        raise Malformed("signature_malformed", "signedData is empty")
    fields = _kids(der, wrapper[0][2], wrapper[0][3])
    certificates = []
    signers = []
    for field in fields:
        if field[0] == 0xA0:
            for cert in _kids(der, field[2], field[3]):
                if cert[0] == 0x30:
                    certificates.append(der[cert[1]:cert[4]])
        elif field[0] == 0x31:
            signers.append(field)
    if not signers:
        raise Malformed("signature_malformed", "the PKCS#7 block carries no signer")
    # The last SET is signerInfos; the first is digestAlgorithms. Each of its
    # children is a SignerInfo SEQUENCE.
    info_set = signers[-1]
    infos = _kids(der, info_set[2], info_set[3])
    if not infos:
        raise Malformed("signature_malformed", "the PKCS#7 block carries no signer")
    signers = []
    for info in infos:
        signers.append(info)
    for signer in signers:
        parts = _kids(der, signer[2], signer[3])
        digest_oid = None
        signed_attributes = None
        signature = None
        # SignerInfo: version, issuerAndSerialNumber, digestAlgorithm,
        # [0] authenticatedAttributes?, signatureAlgorithm, signature.
        for index, part in enumerate(parts):
            if part[0] == 0x30 and index >= 2 and digest_oid is None:
                inner = _kids(der, part[2], part[3])
                if inner:
                    digest_oid = _oid(der, inner[0][2], inner[0][3])
            elif part[0] == 0xA0:
                signed_attributes = part
            elif part[0] == 0x04:
                signature = der[part[2]:part[3]]
        if digest_oid is None or signature is None:
            raise Malformed("signature_malformed", "a PKCS#7 signer is missing its digest or its signature")
        message_digest = None
        covered = None
        if signed_attributes is not None:
            # The signature covers the attributes re-tagged as a SET, not the content.
            raw = bytearray(der[signed_attributes[1]:signed_attributes[4]])
            raw[0] = 0x31
            covered = bytes(raw)
            for attribute in _kids(der, signed_attributes[2], signed_attributes[3]):
                pieces = _kids(der, attribute[2], attribute[3])
                if not pieces:
                    continue
                if _oid(der, pieces[0][2], pieces[0][3]) != MESSAGE_DIGEST_OID:
                    continue
                values = _kids(der, pieces[1][2], pieces[1][3])
                if values:
                    message_digest = der[values[0][2]:values[0][3]]
        signers[-1] = {
            "digest_algorithm": HASH_OIDS.get(digest_oid, digest_oid),
            "signature": signature,
            "signed_attributes": covered,
            "message_digest": message_digest,
        }
        break
    return {"certificates": certificates, "signer": signers[0] if signers else None}


# ---------------------------------------------------------------------------
# The APK Signing Block: v2 and v3
# ---------------------------------------------------------------------------
def _eocd(blob):
    offset = blob.rfind(b"PK\x05\x06")
    if offset < 0 or offset + 22 > len(blob):
        raise Malformed("not_an_apk", "the archive has no end-of-central-directory record")
    _sig, _disk, _cd_disk, _here, _total, cd_size, cd_offset, _clen = struct.unpack(
        "<IHHHHIIH", blob[offset:offset + 22])
    return {"offset": offset, "cd_size": cd_size, "cd_offset": cd_offset}


def _signing_block(blob, eocd):
    """The block's byte range and its id -> value pairs, or None when absent."""
    end = eocd["cd_offset"]
    if end < 32 or blob[end - 16:end] != SIG_BLOCK_MAGIC:
        return None
    size = struct.unpack("<Q", blob[end - 24:end - 16])[0]
    start = end - size - 8
    if start < 0 or struct.unpack("<Q", blob[start:start + 8])[0] != size:
        raise Malformed("signature_malformed", "the APK Signing Block's two size fields disagree")
    pairs = {}
    offset = start + 8
    while offset < end - 24:
        length = struct.unpack("<Q", blob[offset:offset + 8])[0]
        if length < 4 or offset + 8 + length > end - 24:
            raise Malformed("signature_malformed", "a signing-block pair runs past the block")
        pair_id = struct.unpack("<I", blob[offset + 8:offset + 12])[0]
        pairs[pair_id] = blob[offset + 12:offset + 8 + length]
        offset += 8 + length
    return {"start": start, "end": end, "pairs": pairs}


def _lp(blob, offset, end):
    """A uint32-length-prefixed slice: (bytes, next offset)."""
    if offset + 4 > end:
        raise Malformed("signature_malformed", "a length prefix runs past its container")
    length = struct.unpack("<I", blob[offset:offset + 4])[0]
    start = offset + 4
    if start + length > end:
        raise Malformed("signature_malformed", "a length-prefixed value runs past its container")
    return blob[start:start + length], start + length


def _lp_sequence(blob):
    out = []
    offset = 0
    while offset < len(blob):
        item, offset = _lp(blob, offset, len(blob))
        out.append(item)
    return out


def parse_scheme_block(value, scheme):
    """The signers of one v2/v3 block, with the signed data each signature covers."""
    signers = []
    # The block's value is a length-prefixed sequence of length-prefixed signers.
    signers_blob, _n = _lp(value, 0, len(value))
    for raw in _lp_sequence(signers_blob):
        signed_data, offset = _lp(raw, 0, len(raw))
        if scheme.startswith("v3"):
            # A v3 signer carries its SDK range between the signed data and the
            # signatures; reading it as part of a length prefix walks off the end.
            if offset + 8 > len(raw):
                raise Malformed("signature_malformed", "a %s signer is too short for its SDK range" % scheme)
            offset += 8
        signatures, offset = _lp(raw, offset, len(raw))
        public_key, offset = _lp(raw, offset, len(raw))
        # signed data is three length-prefixed fields in order: the digests, the
        # certificates and the additional attributes. Reading them in that order
        # is the whole parse; treating the certificate list as another digest
        # record is what reads a length prefix that is not one.
        digests_blob, cursor = _lp(signed_data, 0, len(signed_data))
        certificates_blob, cursor = _lp(signed_data, cursor, len(signed_data))
        attributes = signed_data[cursor:]
        digests = []
        for item in _lp_sequence(digests_blob):
            if len(item) < 8:
                raise Malformed("signature_malformed", "a %s digest record is truncated" % scheme)
            algorithm = struct.unpack("<I", item[0:4])[0]
            body, _n = _lp(item, 4, len(item))
            digests.append({"algorithm": algorithm, "digest": body})
        certificates = _lp_sequence(certificates_blob)
        signature_list = []
        for item in _lp_sequence(signatures):
            if len(item) < 8:
                raise Malformed("signature_malformed", "a %s signature record is truncated" % scheme)
            algorithm = struct.unpack("<I", item[0:4])[0]
            body, _n = _lp(item, 4, len(item))
            signature_list.append({"algorithm": algorithm, "signature": body})
        signers.append({
            "signed_data": signed_data,
            "digests": digests,
            "certificates": certificates,
            "attributes": attributes,
            "signatures": signature_list,
            "public_key": public_key,
        })
    return signers


def _content_digest(blob, sections, algorithm):
    """The v2/v3 chunked digest over the sections the signature covers.

    Each chunk digests as H(0xa5 || uint32 chunk length || chunk), and the
    top-level digest is H(0x5a || uint32 chunk count || the chunk digests).
    The two prefixes are not decoration: a digest computed over the chunks
    alone is a different number for the same file, and comparing it to the
    signed one reports every package as tampered.
    """
    chunks = []
    for section in sections:
        for start in range(0, len(section), CHUNK):
            piece = section[start:start + CHUNK]
            chunks.append(_digest(algorithm, b"\xa5" + struct.pack("<I", len(piece)) + piece))
    header = b"\x5a" + struct.pack("<I", len(chunks))
    return _digest(algorithm, header + b"".join(chunks))


def _sections(blob, entries, eocd, block_start):
    """The three sections an APK signature covers, in the order it covers them.

    Section 1 is the file from offset 0 to the start of the signing block, not
    the concatenated entry data: the local headers are inside it, and a digest
    computed over the data alone is a digest of a file that does not exist.
    """
    contents = blob[0:block_start]
    central = blob[eocd["cd_offset"]:eocd["cd_offset"] + eocd["cd_size"]]
    tail = bytearray(blob[eocd["offset"]:])
    struct.pack_into("<I", tail, 16, block_start)
    return [contents, central, bytes(tail)]


# ---------------------------------------------------------------------------
# The zip, read with its own offsets so the sections can be rebuilt
# ---------------------------------------------------------------------------
def read_entries(blob):
    entries = []
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for info in archive.infolist():
            header = info.header_offset
            if blob[header:header + 4] != b"PK\x03\x04":
                raise Malformed("not_an_apk", "an entry has no local header where the directory says it is")
            name_length = struct.unpack("<H", blob[header + 26:header + 28])[0]
            extra_length = struct.unpack("<H", blob[header + 28:header + 30])[0]
            entries.append({
                "name": info.filename,
                "compress_size": info.compress_size,
                "size": info.file_size,
                "crc": info.CRC,
                "data_start": header + 30 + name_length + extra_length,
                "method": info.compress_type,
            })
    return entries


# ---------------------------------------------------------------------------
# The v1 signature: manifest digests, CERT.SF, and the PKCS#7 block
# ---------------------------------------------------------------------------
def parse_manifest(text):
    """MANIFEST.MF as {name: {header: value}}, with the main section under ''.

    A manifest wraps any line longer than 72 bytes, and a continuation line
    starts with one space. A wrapped `Name:` is the case that matters here: the
    name of the section is itself continued, so a parser that appends the
    continuation to the previous *header* silently shortens the name and then
    reports the entry as unsigned. It is appended to the name.
    """
    sections = {}
    current = ""
    last_key = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith(" "):
            if last_key is None and current:
                # The section's own name continues onto this line.
                renamed = current + line[1:]
                sections[renamed] = sections.pop(current)
                current = renamed
            elif last_key is not None and current in sections:
                sections[current][last_key] += line[1:]
            continue
        key, _sep, value = line.partition(": ")
        if key.strip() == "Name":
            current = value.strip()
            sections[current] = {}
            last_key = None
            continue
        sections.setdefault(current, {})[key.strip()] = value.strip()
        last_key = key.strip()
    return sections


def verify_v1(blob, entries, archive, facts):
    """What the v1 signature says, and whether it holds over these bytes."""
    names = [entry["name"] for entry in entries]
    signature_files = [name for name in names if V1_SIGNATURE_NAMES.match(name)]
    facts["files"] = signature_files
    if "META-INF/MANIFEST.MF" not in names or not signature_files:
        facts["present"] = False
        return
    facts["present"] = True
    manifest_bytes = archive.read("META-INF/MANIFEST.MF")
    try:
        sections = parse_manifest(manifest_bytes.decode("utf-8", "replace"))
    except Exception as failure:  # noqa: BLE001 - an unreadable manifest is a fact about the file
        facts["error"] = "the manifest could not be parsed: %s" % failure
        return
    covered = 0
    mismatched = []
    for name, headers in sections.items():
        if not name:
            continue
        entry = next((item for item in entries if item["name"] == name), None)
        if entry is None:
            mismatched.append({"name": name, "reason": "the manifest names an entry the archive does not have"})
            continue
        checked = False
        for header, value in headers.items():
            match = DIGEST_HEADER.match(header)
            if not match:
                continue
            algorithm = match.group(1).replace("-", "").lower()
            if algorithm not in ("sha1", "sha256", "sha384", "sha512"):
                continue
            try:
                body = archive.read(name)
            except Exception as failure:  # noqa: BLE001 - a member that will not decompress is a fact
                mismatched.append({"name": name, "reason": "the entry could not be read: %s" % failure})
                checked = True
                break
            actual = base64.b64encode(_digest(algorithm, body)).decode("ascii")
            if actual != value:
                mismatched.append({"name": name, "reason": "the %s digest of the entry is not the one signed" % algorithm})
            checked = True
        if checked:
            covered += 1
    unsigned = [name for name in names
                if name not in sections and not V1_NOT_COVERED.match(name)]
    facts["entries_in_manifest"] = len([name for name in sections if name])
    facts["entries_covered"] = covered
    facts["mismatched"] = mismatched[:ENTRY_SAMPLE]
    facts["mismatched_count"] = len(mismatched)
    facts["unsigned_entries"] = unsigned[:ENTRY_SAMPLE]
    facts["unsigned_count"] = len(unsigned)
    # CERT.SF: the manifest's own digest, then the signature over the SF file.
    sf_name = None
    for name in signature_files:
        candidate = name.rsplit(".", 1)[0] + ".SF"
        if candidate in names:
            sf_name = candidate
            break
    facts["sf"] = sf_name
    if not sf_name:
        facts["signed"] = False
        facts["error"] = "there is no .SF file beside the signature block"
        return
    sf_bytes = archive.read(sf_name)
    sf_sections = parse_manifest(sf_bytes.decode("utf-8", "replace"))
    manifest_attr = None
    for header, value in (sf_sections.get("") or {}).items():
        if re.match(r"^SHA-?256-Digest-Manifest$", header, re.IGNORECASE):
            manifest_attr = ("sha256", value)
        elif re.match(r"^SHA-?1-Digest-Manifest$", header, re.IGNORECASE):
            manifest_attr = ("sha1", value)
    if manifest_attr:
        actual = base64.b64encode(_digest(manifest_attr[0], manifest_bytes)).decode("ascii")
        facts["manifest_digest_matches"] = actual == manifest_attr[1]
    else:
        facts["manifest_digest_matches"] = None
    try:
        block = parse_pkcs7(archive.read(signature_files[0]))
    except Malformed as failure:
        facts["signed"] = False
        facts["error"] = failure.detail
        return
    signer = block["signer"]
    facts["digest_algorithm"] = signer["digest_algorithm"]
    certificate = parse_certificate(block["certificates"][0]) if block["certificates"] else None
    facts["signer"] = certificate
    if certificate is None or certificate.get("public_key") is None:
        facts["signed"] = False
        facts["error"] = "the PKCS#7 block carries no certificate with a key this tool verifies"
        return
    content = signer["signed_attributes"] if signer["signed_attributes"] is not None else sf_bytes
    if signer["message_digest"] is not None:
        facts["message_digest_matches"] = signer["message_digest"] == _digest(
            signer["digest_algorithm"], sf_bytes)
    ok, why = rsa_verify(certificate["public_key"], signer["signature"],
                         _digest(signer["digest_algorithm"], content), signer["digest_algorithm"])
    facts["signed"] = ok
    if not ok:
        facts["error"] = why


# ---------------------------------------------------------------------------
# The v2/v3 blocks
# ---------------------------------------------------------------------------
def verify_scheme(blob, entries, eocd, block, scheme_id, facts):
    value = block["pairs"].get(scheme_id)
    if value is None:
        facts["present"] = False
        return
    facts["present"] = True
    scheme = SCHEME_IDS.get(scheme_id, hex(scheme_id))
    facts["scheme"] = scheme
    try:
        signers = parse_scheme_block(value, scheme)
    except Malformed as failure:
        facts["signed"] = False
        facts["error"] = failure.detail
        return
    sections = _sections(blob, entries, eocd, block["start"])
    verified = []
    for signer in signers:
        record = {"digest_matches": None, "signature_verifies": None, "algorithm": None}
        certificate = None
        if signer["certificates"]:
            try:
                certificate = parse_certificate(signer["certificates"][0])
            except Malformed as failure:
                record["error"] = failure.detail
        record["signer"] = certificate
        for digest in signer["digests"]:
            algorithm = SIGNATURE_ALGOS.get(digest["algorithm"])
            if not algorithm:
                continue
            kind, hash_name = algorithm
            record["algorithm"] = "%s-%s" % (kind, hash_name)
            record["digest_matches"] = _content_digest(blob, sections, hash_name) == digest["digest"]
            break
        for signature in signer["signatures"]:
            algorithm = SIGNATURE_ALGOS.get(signature["algorithm"])
            if not algorithm:
                continue
            kind, hash_name = algorithm
            record["algorithm"] = "%s-%s" % (kind, hash_name)
            if kind != "rsa-pkcs1":
                record["signature_verifies"] = None
                record["error"] = ("%s is not an algorithm this tool verifies; the digest was "
                                   "compared and the signature was not" % kind)
                break
            if certificate is None or certificate.get("public_key") is None:
                record["signature_verifies"] = False
                record["error"] = "no certificate with a key this tool verifies"
                break
            ok, why = rsa_verify(certificate["public_key"], signature["signature"],
                                 _digest(hash_name, signer["signed_data"]), hash_name)
            record["signature_verifies"] = ok
            if not ok:
                record["error"] = why
            break
        verified.append(record)
    facts["signers"] = verified
    facts["signed"] = all(item.get("digest_matches") and item.get("signature_verifies")
                          for item in verified) if verified else False


# ---------------------------------------------------------------------------
# Comparing what the run expects with what the file is
# ---------------------------------------------------------------------------
def normalise_hex(value):
    text = str(value or "").strip().replace(":", "").replace(" ", "").lower()
    if re.fullmatch(r"[0-9a-f]{40}", text):
        return "sha1", text
    if re.fullmatch(r"[0-9a-f]{64}", text):
        return "sha256", text
    if re.fullmatch(r"[0-9a-f]{32}", text):
        return "md5", text
    raise ValueError("%r is not a hex fingerprint or hash this tool compares" % value)


def match_fingerprint(expected, certificate):
    try:
        algorithm, value = normalise_hex(expected)
    except ValueError:
        return False, "the expected signer fingerprint is not a hex digest"
    actual = str(certificate.get(algorithm) or "").replace(":", "").lower()
    return actual == value, "" if actual == value else "the %s is %s" % (algorithm, certificate.get(algorithm))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", required=True, help="local .apk file; nothing is installed or run")
    parser.add_argument("--program", help="the program this package is being read for; its policy record decides the stage")
    parser.add_argument("--stage", choices=STAGES, default="discover",
                        help="which stage of the Android chain this run is for; a stage the program's policy does not permit is refused")
    parser.add_argument("--package", help="the package id this run expects, e.g. com.example.app")
    parser.add_argument("--expected-signer-sha256", action="append", default=[],
                        help="the vendor's certificate fingerprint, sha256 or sha1 hex, repeatable")
    parser.add_argument("--expected-cn", help="the vendor name the signer's subject must carry")
    parser.add_argument("--expected-sha256", help="the hash the source published for this file")
    parser.add_argument("--source-url", help="where the bytes were obtained; recorded in the provenance record")
    parser.add_argument("--source-published", action="append", default=[],
                        help="alg:value as the source published it, e.g. md5:b7115671...; repeatable")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-full-document", action="store_true",
                        help="do not write the full document; the report then says so")
    args = parser.parse_args(argv)

    # The program's policy decides the stage before anything is read: a stage the
    # record does not permit is refused by class, with the sentence it rests on,
    # rather than left to the operator to remember.
    policy_record = policy_for(load_policy(), args.program, args.stage)
    closed = policy_closed(policy_record)
    if closed:
        return _refuse(closed[0], closed[1])
    blocked = policy_refusal(policy_record)
    if blocked:
        return _refuse(blocked[0], blocked[1])
    # The program's own asset list decides whether this package is the asset the
    # run is for. Asked here, before the file is opened, so a package that is not
    # the listed one is refused by name rather than read and reported on.
    wrong_asset = asset_refusal(load_policy(), args.program, args.package)
    if wrong_asset:
        return _refuse(wrong_asset[0], wrong_asset[1])

    _contract.count_reads()

    path = args.apk
    if re.match(r"^[a-z]+://", path, re.I):
        return _refuse("not_a_local_file", "%r is a remote target; this tool reads a file on disk" % path)
    if not os.path.isfile(path):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % path)
    if os.path.getsize(path) > APK_LIMIT:
        return _refuse("too_large", "%r is larger than the %d byte limit" % (path, APK_LIMIT))
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
    except OSError as exc:
        return _refuse("unreadable", str(exc))

    apk_sha256 = hashlib.sha256(blob).hexdigest()
    try:
        eocd = _eocd(blob)
        entries = read_entries(blob)
        archive = zipfile.ZipFile(path)
    except Malformed as failure:
        return _refuse(failure.kind, failure.detail)
    except (zipfile.BadZipFile, OSError) as failure:
        return _refuse("not_an_apk", "%r is not a zip archive: %s" % (path, failure))
    if not any(entry["name"] == "AndroidManifest.xml" for entry in entries):
        return _refuse("not_an_apk", "%r has no AndroidManifest.xml at the root" % path)

    diagnostics = []
    schemes = {}
    try:
        block = _signing_block(blob, eocd)
    except Malformed as failure:
        return _refuse(failure.kind, failure.detail)

    v1 = {}
    try:
        verify_v1(blob, entries, archive, v1)
    except Malformed as failure:
        v1 = {"present": True, "signed": False, "error": failure.detail}
    except Exception as failure:  # noqa: BLE001 - a v1 block that will not parse is a fact about the file
        v1 = {"present": True, "signed": False, "error": "the v1 signature could not be read: %s" % failure}
    schemes["v1"] = v1

    for scheme_id, name in ((0x7109871A, "v2"), (0xF05368C0, "v3"), (0x1B93AD61, "v3.1")):
        facts = {}
        if block is None:
            facts = {"present": False}
        else:
            try:
                verify_scheme(blob, entries, eocd, block, scheme_id, facts)
            except Malformed as failure:
                facts = {"present": True, "signed": False, "error": failure.detail}
            except Exception as failure:  # noqa: BLE001 - a block that will not parse is a fact about the file
                facts = {"present": True, "signed": False,
                         "error": "the %s block could not be read: %s" % (name, failure)}
        schemes[name] = facts
    if block is not None and 0x2B09189E in block["pairs"]:
        schemes["source_stamp"] = {"present": True, "verified": False,
                                   "note": "a source stamp is present; its lineage is not validated here"}

    # The signers, by scheme, so a disagreement between them is visible.
    signers = []
    seen = {}
    for name in ("v1", "v2", "v3", "v3.1"):
        facts = schemes.get(name) or {}
        records = []
        if name == "v1" and facts.get("signer"):
            records = [facts["signer"]]
        elif name != "v1":
            records = [item.get("signer") for item in facts.get("signers") or [] if item.get("signer")]
        for certificate in records:
            fingerprint = certificate["sha256"]
            if fingerprint not in seen:
                seen[fingerprint] = {"certificate": certificate, "schemes": []}
                signers.append(seen[fingerprint])
            seen[fingerprint]["schemes"].append(name)

    findings = []
    checks = {}

    signed_schemes = [name for name, facts in schemes.items()
                      if facts.get("present") and facts.get("signed")]
    checks["signature_verified"] = bool(signed_schemes)
    if not checks["signature_verified"]:
        findings.append(_contract.finding(
            title="no signature in this file verifies",
            severity="high",
            kind="apk_signature_absent_or_unverified",
            detail=("no scheme in the container verified over these bytes: %s"
                    % ", ".join("%s=%s" % (name, "present" if facts.get("present") else "absent")
                                for name, facts in schemes.items())),
            checked="read every scheme the container carries and verified each against the file",
            why_it_matters=("an unsigned or unverifiable package is a claim by whoever served it, "
                            "not by the vendor, and a report about it describes a build nobody vouched for"),
            remediation="obtain the package from a source that serves the vendor's own build, and check its signer.",
        ))

    mismatched = []
    for name, facts in schemes.items():
        for item in (facts.get("signers") or []):
            if item.get("digest_matches") is False:
                mismatched.append("%s content digest" % name)
            if item.get("signature_verifies") is False:
                mismatched.append("%s signature" % name)
        if facts.get("mismatched_count"):
            mismatched.append("%d v1 manifest digest(s)" % facts["mismatched_count"])
    checks["digests_match"] = not mismatched
    if mismatched:
        findings.append(_contract.finding(
            title="the file is not the build its signature describes",
            severity="critical",
            kind="apk_signature_digest_mismatch",
            detail="a digest or a signature does not match the bytes in this file: %s" % ", ".join(mismatched),
            checked="compared every signed digest with the bytes the file actually holds",
            why_it_matters=("a package whose signed digest does not match was modified after it was "
                            "signed, which is the definition of a repack"),
            remediation="discard the file and obtain the package again from a source that serves the vendor's build.",
        ))

    checks["signers_agree"] = None
    if len(signers) > 1:
        checks["signers_agree"] = False
        findings.append(_contract.finding(
            title="the schemes in this file were signed by different certificates",
            severity="critical",
            kind="apk_signer_disagreement",
            detail="; ".join("%s by CN=%s" % (",".join(item["schemes"]),
                                              (item["certificate"]["subject"] or {}).get("CN", "?"))
                             for item in signers),
            checked="compared the certificate each scheme carries",
            why_it_matters="two signers in one container is what a repack looks like when the old signature was kept.",
            remediation="discard the file; a build the vendor signed carries one signer.",
        ))
    elif len(signers) == 1:
        checks["signers_agree"] = True

    unsigned = (schemes.get("v1") or {}).get("unsigned_count") or 0
    checks["all_entries_signed"] = None
    if schemes.get("v1", {}).get("present"):
        checks["all_entries_signed"] = unsigned == 0
        if unsigned:
            findings.append(_contract.finding(
                title="%d archive entr%s not covered by the signed manifest" % (unsigned, "y is" if unsigned == 1 else "ies are"),
                severity="high",
                kind="apk_unsigned_entries",
                detail=("the archive holds entries the v1 manifest does not name, so nothing signs them: %s"
                        % ", ".join((schemes["v1"].get("unsigned_entries") or [])[:10])),
                checked="compared the archive's member list with the names the signed manifest covers",
                why_it_matters=("an entry added after signing is how a mirror injects an installer, an "
                                "ad library or a configuration file into someone else's app"),
                remediation="discard the file; the vendor's build has no entry its manifest does not name.",
            ))

    identity = {"expected": {}, "matched": None}
    if args.expected_signer_sha256 or args.expected_cn:
        identity["expected"]["fingerprints"] = args.expected_signer_sha256
        identity["expected"]["common_name"] = args.expected_cn
        if not signers:
            identity["matched"] = False
            identity["reason"] = "the file carries no signer to compare with"
        else:
            matched_all = True
            reasons = []
            for item in signers:
                certificate = item["certificate"]
                if args.expected_cn:
                    actual_cn = (certificate["subject"] or {}).get("CN", "")
                    if actual_cn.strip().lower() != args.expected_cn.strip().lower():
                        matched_all = False
                        reasons.append("CN is %r, not %r" % (actual_cn, args.expected_cn))
                for expected in args.expected_signer_sha256:
                    ok, why = match_fingerprint(expected, certificate)
                    if not ok:
                        matched_all = False
                        reasons.append(why)
            identity["matched"] = matched_all
            identity["reason"] = "; ".join(reasons)
        checks["signer_matches_expected"] = identity["matched"]
        if not identity["matched"]:
            names = "; ".join("CN=%s sha256=%s" % ((item["certificate"]["subject"] or {}).get("CN", "?"),
                                                    item["certificate"]["sha256"]) for item in signers)
            findings.append(_contract.finding(
                title="the signer is not the vendor this run expects",
                severity="high",
                kind="apk_signer_mismatch",
                detail="the file is signed by %s; the run expected %s%s"
                       % (names or "nobody",
                          args.expected_cn or "",
                          (" (%s)" % identity.get("reason")) if identity.get("reason") else ""),
                checked="compared the signer's certificate with the identity the run named",
                why_it_matters=("a package signed by a mirror is the mirror's build of someone else's app, "
                                "and every finding about it is a finding about the mirror"),
                remediation="obtain the package from the vendor's own listing or a source that serves the vendor's signature.",
            ))

    source = {"url": args.source_url, "published": args.source_published}
    hash_matches = None
    if args.expected_sha256 or args.source_published:
        wanted = list(args.source_published)
        if args.expected_sha256:
            wanted.append("sha256:%s" % args.expected_sha256)
        results = []
        for item in wanted:
            algorithm, _sep, value = str(item).partition(":")
            algorithm = algorithm.strip().lower()
            if algorithm not in ("md5", "sha1", "sha256"):
                diagnostics.append("the published hash %r names an algorithm this tool does not compare" % item)
                continue
            try:
                _alg, normalised = normalise_hex(value)
            except ValueError:
                diagnostics.append("the published hash %r is not a hex digest" % item)
                continue
            actual = hashlib.new(algorithm, blob).hexdigest()
            results.append({"algorithm": algorithm, "published": normalised,
                            "actual": actual, "matches": actual == normalised.lower()})
        source["comparisons"] = results
        hash_matches = all(item["matches"] for item in results) if results else None
    checks["hash_matches_published"] = hash_matches
    if hash_matches is False:
        findings.append(_contract.finding(
            title="the file is not the one the source published",
            severity="high",
            kind="apk_hash_mismatch",
            detail="; ".join("%s published %s, the file is %s" % (item["algorithm"], item["published"], item["actual"])
                             for item in source.get("comparisons") or [] if not item["matches"]),
            checked="hashed the file and compared it with the hash the source publishes",
            why_it_matters="a hash that does not match means the bytes served are not the bytes the listing describes.",
            remediation="discard the file and re-obtain it; if the hash still differs, the source is serving something else.",
        ))

    package = None
    try:
        manifest = manifest_audit.audit_manifest(manifest_audit.Path(path))
        package = manifest.get("package")
    except Exception as failure:  # noqa: BLE001 - a manifest that cannot be read is a diagnostic
        diagnostics.append("the package name could not be read from the manifest: %s" % failure)
    checks["package_matches_expected"] = None
    if args.package:
        checks["package_matches_expected"] = (package or "").strip().lower() == args.package.strip().lower()
        if not checks["package_matches_expected"]:
            findings.append(_contract.finding(
                title="the package in the file is not the package this run named",
                severity="high",
                kind="apk_package_mismatch",
                detail="the file declares %r; the run expected %r" % (package, args.package),
                checked="read the manifest's package attribute and compared it with the expected id",
                why_it_matters="a package id that does not match the scope entry means the analysis is about another app.",
                remediation="check which package the scope names and obtain that one.",
            ))

    reasons = [name for name, value in checks.items() if value is False]
    verdict = "proven" if checks["signature_verified"] and not reasons else "not_proven"

    provenance = {
        "verdict": verdict,
        "reasons": reasons,
        "checks": checks,
        "apk": {"path": path, "sha256": apk_sha256, "md5": hashlib.md5(blob).hexdigest(),
                "size": len(blob), "entries": len(entries), "package": package},
        "signers": [{"sha256": item["certificate"]["sha256"], "sha1": item["certificate"]["sha1"],
                     "subject": item["certificate"]["subject"], "issuer": item["certificate"]["issuer"],
                     "not_before": item["certificate"]["not_before"],
                     "not_after": item["certificate"]["not_after"],
                     "key": item["certificate"]["key"], "schemes": item["schemes"]}
                    for item in signers],
        "schemes": {name: {key: value for key, value in facts.items() if key != "signer"}
                    for name, facts in schemes.items()},
        "identity": identity,
        "source": source,
        "program": args.program,
        "policy": policy_record,
        "record": {
            "program": args.program,
            "package": package or args.package,
            "sha256": apk_sha256,
            "size": len(blob),
            "signer_sha256": signers[0]["certificate"]["sha256"] if signers else None,
            "signer_cn": (signers[0]["certificate"]["subject"] or {}).get("CN") if signers else None,
            "source_url": args.source_url,
            "verdict": verdict,
            "stage": args.stage,
            "policy_state": (policy_record or {}).get("state"),
            "policy_quote": (policy_record or {}).get("quote"),
            "policy_source": (policy_record or {}).get("source"),
            "policy_basis_strength": (policy_record or {}).get("basis_strength"),
            "policy_constraints": (policy_record or {}).get("constraints"),
        },
    }

    full = {
        "tool": "apk_provenance",
        "status": "completed",
        "apk": provenance["apk"],
        "schemes": provenance["schemes"],
        "signers": provenance["signers"],
        "entries": [{"name": entry["name"], "size": entry["size"], "crc": entry["crc"],
                     "sha256": _member_digest(archive, entry["name"])}
                    for entry in entries],
        "v1_mismatched": (schemes.get("v1") or {}).get("mismatched") or [],
        "v1_unsigned": (schemes.get("v1") or {}).get("unsigned_entries") or [],
        "provenance": {key: provenance[key] for key in ("verdict", "reasons", "checks", "identity", "source")},
    }
    full_block = None
    if not args.no_full_document:
        name = "%s%s.json" % (FULL_DOCUMENT_PREFIX, apk_sha256[:12])
        try:
            text = json.dumps(full, separators=(",", ":"), ensure_ascii=False)
            with open(name, "w", encoding="utf-8") as handle:
                handle.write(text)
            full_block = {"name": name, "path": os.path.abspath(name),
                          "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                          "size": len(text.encode("utf-8")),
                          "holds": "every archive member with its hash, and the full signature detail"}
        except OSError as failure:
            diagnostics.append("the full document could not be written: %s" % failure)

    provenance["report"] = {
        "complete": True,
        "sampled": {"unsigned_entries": ENTRY_SAMPLE, "mismatched_entries": ENTRY_SAMPLE},
        "full_document": full_block,
        "note": ("the entry lists above are samples; the full document holds every member and its hash"
                 if full_block else "no full document was written for this run (--no-full-document)"),
    }

    summary_bits = []
    if signers:
        summary_bits.append("signed by CN=%s (%s)" % (
            (signers[0]["certificate"]["subject"] or {}).get("CN", "?"),
            signers[0]["certificate"]["sha256"][:23] + "..."))
    summary_bits.append("verdict %s" % verdict)
    if reasons:
        summary_bits.append("failed: %s" % ", ".join(reasons))

    payload = _contract.report(
        tool="apk_provenance",
        target=package or os.path.basename(path),
        status="completed",
        summary="%s: %s." % (package or os.path.basename(path), "; ".join(summary_bits)),
        findings=findings,
        results={"provenance": provenance},
        diagnostics=diagnostics,
        extra={"apk_sha256": apk_sha256, "version": "1.0.0"},
    )

    if args.json:
        print(json.dumps(payload, indent=1))
        return 0

    print("%s  %s" % (package or os.path.basename(path), apk_sha256))
    print("verdict: %s%s" % (verdict, (" (%s)" % ", ".join(reasons)) if reasons else ""))
    for item in signers:
        print("  signer  %-28s %s  [%s]" % ((item["certificate"]["subject"] or {}).get("CN", "?"),
                                            item["certificate"]["sha256"],
                                            ",".join(item["schemes"])))
    for name, facts in schemes.items():
        state = "signed" if facts.get("signed") else ("present" if facts.get("present") else "absent")
        print("  %-7s %s%s" % (name, state, (" (%s)" % facts["error"]) if facts.get("error") else ""))
    for finding in findings:
        print("  finding %-9s %s" % (finding["severity"], finding["title"]))
    for note in diagnostics:
        print("  diagnostic: %s" % note)
    return 0


def _member_digest(archive, name):
    try:
        return hashlib.sha256(archive.read(name)).hexdigest()
    except Exception:  # noqa: BLE001 - a member that will not decompress has no digest here
        return None


if __name__ == "__main__":
    sys.exit(main())
