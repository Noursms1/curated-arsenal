"""Read an APK's surface without installing or running it: what is inside the container, what the code carries, and whether the file is the file it claims to be.

An APK is a zip with a manifest, one or more DEX files and a signature. Every
question a static review starts from is answered by that container and by the DEX
string pool, and none of it needs a device, an emulator or a decompiler:

  * the hashes - the APK itself, every member, and the checksum and signature each
    DEX carries about its own bytes, so "the same build" is a fact rather than a
    claim;
  * the manifest, read by the manifest audit this catalogue already had, so the
    permissions and the exported components are reported the same way in both
    places instead of twice in two shapes;
  * the classes each DEX declares, and the strings in its pool, with the
    credential-shaped ones named and attributed to the DEX they were found in;
  * the signature files present, and the native libraries by ABI, each of which is
    a pointer to `elf_surface` rather than a second ELF reader.

Nothing is executed and nothing is sent. The file on disk is the whole input.

Declared limits: zero network requests and one local file; a DEX whose header or
tables cannot be walked refuses the APK rather than reporting a string scan over
the DEX files that happened to parse; strings are attributed to the DEX that
carries them and not to a class, because that needs the instruction stream and a
decoder this tool does not have; APK Signature Scheme v2/v3 blocks are not read,
so only the v1 files in META-INF are named; `resources.arsc` is hashed and not
parsed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import zipfile
import zlib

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
    "dex_malformed",
    "unreadable",
)

ARCHIVE_LIMIT = 512 * 1024 * 1024
# What the report prints of each table. A real package carries tens of
# thousands of classes and entries, and a payload that lists all of them is a
# dump rather than a report: the runner keeps 128 KiB of stdout, so the whole
# thing used to be cut and a reader got a truncated answer that looked whole.
# The report prints a sample of each table and names the file that holds the
# rest, with its sha256, so nothing is lost and nothing pretends to be complete.
CLASS_SAMPLE = 60
STRING_SAMPLE = 40
STRING_PREVIEW = 120
ENTRY_SAMPLE = 50
FULL_DOCUMENT_PREFIX = "apk_surface-full-"
DEX_NAME = re.compile(r"^classes\d*\.dex$")

# Credential shapes worth naming, strongest first. The order is not cosmetic: a
# forty-character secret in an `aws_secret_access_key = "..."` assignment is also
# a hardcoded-password shape, and the report names it once, under the family that
# actually identifies it. Every family carries the reason it is on the list.
SECRET_FAMILIES = (
    ("aws_access_key_id",
     re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b"),
     "high",
     "an AWS access key id identifies the account a credential belongs to and is the half that is stored in code"),
    ("aws_secret_access_key",
     re.compile(r"(?i)aws_?secret[_a-z]*\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"),
     "critical",
     "the secret half of an AWS key pair; with the id beside it, it signs requests as the account"),
    ("google_api_key",
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
     "high",
     "a Google API key is billed to the project it belongs to and reaches whatever the key is allowed to call"),
    ("google_oauth_client_secret",
     re.compile(r"\bGOCSPX-[0-9A-Za-z_-]{28}\b"),
     "high",
     "an OAuth client secret is the half of a client credential that is supposed to stay on a server"),
    ("firebase_url",
     re.compile(r"https://[a-z0-9][a-z0-9-]*\.(?:firebaseio\.com|firebasedatabase\.app)"),
     "medium",
     "a Firebase database URL in an app names a backend; whether it is open is a separate check, and the name is the start of it"),
    ("slack_token",
     re.compile(r"\bxox[abposr]-[0-9A-Za-z-]{10,}"),
     "critical",
     "a Slack token acts as the app or bot it was issued to, against the workspace it was installed in"),
    ("stripe_live_key",
     re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}"),
     "critical",
     "a live Stripe key moves real money or reads real customer records"),
    ("github_token",
     re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b"),
     "critical",
     "a GitHub token reaches every repository its owner granted it"),
    ("private_key_block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
     "high",
     "a private key block in an app is the key itself, not a reference to one"),
    ("jwt",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "medium",
     "a signed token in the string pool is a session or a service credential that was compiled in rather than fetched"),
    ("basic_auth_url",
     re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:[^/\s@]{1,64}@[^/\s]{1,128}"),
     "high",
     "credentials in a URL travel in every log and every crash report that records the address"),
    ("hardcoded_password",
     re.compile(r"(?i)(?:password|passwd|pwd|passphrase|secret|api_?key|token)\s*[:=]\s*[\"']([^\"']{6,})[\"']"),
     "medium",
     "a password or key written as a literal is the same string in every install of the app"),
)

# A value that says "put your key here" is not a key. Without this the weakest
# family fires on every configuration template in every app, and a reader who
# learns to skip it will skip the real one too.
PLACEHOLDER_HINTS = ("your_", "your-", "xxxx", "changeme", "placeholder", "example",
                     "redacted", "dummy", "todo", "insert_", "fixme", "sample")
PLACEHOLDER_EXACT = {"password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
                     "null", "none", "nil", "undefined", "string", "true", "false"}


class DexError(Exception):
    """A DEX this tool cannot walk, with the class a refusal is reported under."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def _refuse(kind, detail):
    print(json.dumps({"tool": "apk_surface", "status": "refused",
                      "refusal": {"class": kind, "detail": detail}}, indent=1))
    return 2


def _uleb128(blob, offset):
    """One unsigned LEB128 at `offset`, as (value, next_offset)."""
    result = 0
    shift = 0
    while True:
        if offset >= len(blob):
            raise DexError("dex_malformed", "a length field runs past the end of the file")
        byte = blob[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 35:
            raise DexError("dex_malformed", "a length field is longer than the format allows")


def parse_dex(name, blob):
    """The header, the string pool, the type table and the class table of one DEX.

    Only what the format puts in fixed-width tables is read: no instruction
    stream, no debug info, no annotations. That is the part this tool can prove,
    and the part a string scan needs.
    """
    if len(blob) < 0x70 or blob[:4] != b"dex\n":
        raise DexError("dex_malformed", "%s does not start with a DEX header" % name)
    version = blob[4:8].decode("ascii", "replace").rstrip("\x00")
    file_size, header_size, endian_tag = struct.unpack_from("<III", blob, 32)
    if header_size != 0x70:
        raise DexError("dex_malformed", "%s declares a header of %d bytes, not 112" % (name, header_size))
    if endian_tag != 0x12345678:
        raise DexError("dex_malformed", "%s declares endian tag %#x; a reverse-endian DEX is not read"
                       % (name, endian_tag))
    string_ids_size, string_ids_off = struct.unpack_from("<II", blob, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", blob, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", blob, 96)
    for label, offset, count, width in (("string_ids", string_ids_off, string_ids_size, 4),
                                        ("type_ids", type_ids_off, type_ids_size, 4),
                                        ("class_defs", class_defs_off, class_defs_size, 32)):
        if count and offset + count * width > len(blob):
            raise DexError("dex_malformed", "%s: the %s table ends past the end of the file (%d entries at %d)"
                           % (name, label, count, offset))

    strings = []
    for position in range(string_ids_size):
        offset = struct.unpack_from("<I", blob, string_ids_off + 4 * position)[0]
        length, cursor = _uleb128(blob, offset)
        end = blob.find(b"\x00", cursor)
        if end < 0:
            raise DexError("dex_malformed", "%s: string %d has no terminator" % (name, position))
        raw = blob[cursor:end]
        strings.append(raw.decode("utf-8", "replace"))
        if length != len(strings[-1]):
            # The declared length is in UTF-16 units and the payload is MUTF-8;
            # they differ for anything outside ASCII, and a mismatch on an ASCII
            # string is a sign the pool is not where the header says it is.
            if raw.isascii() and length != len(raw):
                raise DexError("dex_malformed", "%s: string %d declares %d characters and carries %d"
                               % (name, position, length, len(raw)))

    types = []
    for position in range(type_ids_size):
        index = struct.unpack_from("<I", blob, type_ids_off + 4 * position)[0]
        types.append(strings[index] if index < len(strings) else None)

    classes = []
    for position in range(class_defs_size):
        class_idx = struct.unpack_from("<I", blob, class_defs_off + 32 * position)[0]
        classes.append(types[class_idx] if class_idx < len(types) else None)

    checksum_declared = struct.unpack_from("<I", blob, 8)[0]
    return {
        "name": name,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size": len(blob),
        "version": version,
        "file_size_declared": file_size,
        "file_size_matches": file_size == len(blob),
        "checksum": {
            "declared": "%08x" % checksum_declared,
            "computed": "%08x" % (zlib.adler32(blob[12:]) & 0xFFFFFFFF),
            "matches": checksum_declared == (zlib.adler32(blob[12:]) & 0xFFFFFFFF),
        },
        "signature": {
            "declared": blob[12:32].hex(),
            "computed": hashlib.sha1(blob[32:]).hexdigest(),
            "matches": blob[12:32] == hashlib.sha1(blob[32:]).digest(),
        },
        "counts": {
            "strings": string_ids_size,
            "types": type_ids_size,
            "classes": class_defs_size,
        },
        "classes": classes,
        "strings": strings,
    }


def _placeholder(value):
    lowered = value.strip().lower()
    if not lowered:
        return True
    if lowered in PLACEHOLDER_EXACT:
        return True
    if lowered.startswith("<") and lowered.endswith(">"):
        return True
    if set(lowered) <= {"x", "*", "."}:
        return True
    return any(hint in lowered for hint in PLACEHOLDER_HINTS)


def scan_strings(dex_name, strings):
    """Every credential-shaped literal in one DEX's string pool, one family each."""
    found = []
    claimed = set()
    for family, pattern, severity, why in SECRET_FAMILIES:
        for text in strings:
            for match in pattern.finditer(text):
                # A family that only shows itself through an assignment reports the
                # secret, not the line it was assigned on: the credential is what a
                # reader has to rotate, and the line is evidence.
                value = match.group(1) if pattern.groups else match.group(0)
                if family == "hardcoded_password" and _placeholder(value):
                    continue
                if value in claimed:
                    continue
                claimed.add(value)
                found.append({
                    "family": family,
                    "value": value,
                    "matched": match.group(0),
                    "dex": dex_name,
                    "severity": severity,
                    "why": why,
                    "string": text,
                })
    return found


def _members(archive):
    entries = []
    for info in archive.infolist():
        digest = hashlib.sha256()
        with archive.open(info) as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
        entries.append({
            "name": info.filename,
            "size": info.file_size,
            "compressed_size": info.compress_size,
            "method": "deflate" if info.compress_type == zipfile.ZIP_DEFLATED else "stored",
            "crc32": "%08x" % (info.CRC & 0xFFFFFFFF),
            "sha256": digest.hexdigest(),
        })
    return entries


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", required=True, help="local .apk file; nothing is installed or run")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-full-document", action="store_true",
                        help="do not write the full document; the report then says so")
    args = parser.parse_args(argv)

    # The evidence this run stands on. A tool that reads a file sends nothing, so
    # its traffic count is zero however much it examined; the counter is installed
    # here, before the first read, and the numbers the payload carries are what the
    # process took out of its files rather than what this tool says it read.
    _contract.count_reads()

    path = args.apk
    if re.match(r"^[a-z]+://", path, re.I):
        return _refuse("not_a_local_file", "%r is a remote target; this tool reads a file on disk" % path)
    if not os.path.isfile(path):
        return _refuse("not_a_local_file", "%r is not a file this tool can read" % path)
    if os.path.getsize(path) > ARCHIVE_LIMIT:
        return _refuse("too_large", "%r is larger than the %d byte limit" % (path, ARCHIVE_LIMIT))
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
    except OSError as exc:
        return _refuse("unreadable", str(exc))

    apk_sha256 = hashlib.sha256(blob).hexdigest()
    try:
        import io
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as exc:
        return _refuse("not_an_apk", "%r is not a zip archive: %s" % (path, exc))

    with archive:
        names = archive.namelist()
        if "AndroidManifest.xml" not in names:
            return _refuse("not_an_apk", "%r has no AndroidManifest.xml at the root" % path)
        entries = _members(archive)
        dex_names = sorted((name for name in names if DEX_NAME.match(name)),
                           key=lambda name: (len(name), name))
        if not dex_names:
            return _refuse("not_an_apk", "%r carries no classes.dex" % path)
        dexes = []
        for name in dex_names:
            try:
                dexes.append(parse_dex(name, archive.read(name)))
            except DexError as failure:
                return _refuse(failure.kind, failure.detail)

    diagnostics = []
    manifest = None
    manifest_findings = []
    try:
        manifest = manifest_audit.audit_manifest(manifest_audit.Path(path))
        manifest_findings = manifest_audit.as_findings(manifest, str(path))
    except Exception as failure:  # noqa: BLE001 - a manifest that cannot be read is a diagnostic, not a crash
        diagnostics.append("the manifest could not be read: %s" % failure)

    secrets = []
    scanned = 0
    for dex in dexes:
        scanned += len(dex["strings"])
        secrets.extend(scan_strings(dex["name"], dex["strings"]))

    findings = []
    for item in secrets:
        findings.append(_contract.finding(
            title="%s in %s" % (item["family"], item["dex"]),
            severity=item["severity"],
            confidence="firm",
            kind="android_secret_%s" % item["family"],
            detail="a %s-shaped literal is in the string pool of %s: %s"
                   % (item["family"], item["dex"], item["value"]),
            checked="read the string pool of %s from %s" % (item["dex"], apk_sha256),
            evidence_items=[_contract.evidence("dex_string", item["family"], item["value"])],
            why_it_matters=item["why"],
            remediation="treat the credential as exposed: rotate it, and fetch it at run time instead of compiling it in.",
        ))
    findings.extend(manifest_findings)

    signature_files = [name for name in names
                       if name.startswith("META-INF/")
                       and name.upper().endswith((".RSA", ".DSA", ".EC"))]
    native = [{"name": entry["name"],
               "abi": entry["name"].split("/")[1] if entry["name"].count("/") > 1 else "",
               "sha256": entry["sha256"], "size": entry["size"]}
              for entry in entries if entry["name"].startswith("lib/") and entry["name"].endswith(".so")]

    counts = {
        "entries": len(entries),
        "dex": len(dexes),
        "classes": sum(dex["counts"]["classes"] for dex in dexes),
        "strings": scanned,
        "secrets": len(secrets),
        "native_libraries": len(native),
    }
    # The whole of every table, in one file. The report below is a sample of it,
    # and the two are tied together by the hash of this file rather than by a
    # promise: a reader who wants the 24,530th class name opens the document and
    # checks that hash.
    full = {
        "tool": "apk_surface",
        "status": "completed",
        "apk": {"path": path, "sha256": apk_sha256, "size": len(blob),
                "entries": len(entries)},
        "dex": [{key: dex[key] for key in ("name", "sha256", "size", "version", "file_size_declared",
                                           "file_size_matches", "checksum", "signature", "counts")}
                for dex in dexes],
        "classes": {dex["name"]: dex["classes"] for dex in dexes},
        "strings": {dex["name"]: dex["strings"] for dex in dexes},
        "entries": entries,
        "counts": counts,
    }
    full_block = None
    if not args.no_full_document:
        name = "%s%s.json" % (FULL_DOCUMENT_PREFIX, apk_sha256[:12])
        try:
            text = json.dumps(full, separators=(",", ":"), ensure_ascii=False)
            with open(name, "w", encoding="utf-8") as handle:
                handle.write(text)
            full_block = {
                "name": name,
                "path": os.path.abspath(name),
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "size": len(text.encode("utf-8")),
                "holds": "every class, every string and every archive member this run read",
            }
        except OSError as failure:
            diagnostics.append("the full document could not be written: %s" % failure)

    document = {
        "tool": "apk_surface",
        "status": "completed",
        "apk": full["apk"],
        "signature": {
            "v1_files": signature_files,
            "schemes": ["v1"] if signature_files else [],
            "not_read": "APK Signature Scheme v2 and v3 blocks are not read; only the v1 files in META-INF are named",
        },
        "dex": full["dex"],
        "dex_integrity": {dex["name"]: {"checksum_matches": dex["checksum"]["matches"],
                                        "signature_matches": dex["signature"]["matches"]}
                          for dex in dexes},
        # Samples, each with the count it was taken from, so a reader can tell a
        # short list from a short package.
        "classes": {dex["name"]: dex["classes"][:CLASS_SAMPLE] for dex in dexes},
        "class_counts": {dex["name"]: dex["counts"]["classes"] for dex in dexes},
        "strings": {dex["name"]: [text[:STRING_PREVIEW] for text in dex["strings"][:STRING_SAMPLE]]
                    for dex in dexes},
        "string_counts": {dex["name"]: dex["counts"]["strings"] for dex in dexes},
        "secrets": {"found": secrets, "families_declared": [family for family, _, _, _ in SECRET_FAMILIES],
                    "strings_scanned": scanned},
        "manifest": manifest,
        "native": native,
        "entries": entries[:ENTRY_SAMPLE],
        "entry_counts": {"entries": len(entries),
                         "bytes": sum(entry["size"] for entry in entries)},
        "counts": counts,
        "report": {
            "complete": True,
            "findings": "every finding this tool produced is in this payload",
            "sampled": {"classes_per_dex": CLASS_SAMPLE, "strings_per_dex": STRING_SAMPLE,
                        "string_preview_chars": STRING_PREVIEW,
                        "entries": ENTRY_SAMPLE},
            "full_document": full_block,
            "note": ("the tables above are samples of the counts beside them; the full "
                     "document holds every class, string and member, and its sha256 is in "
                     "full_document"
                     if full_block else
                     "the tables above are samples of the counts beside them, and no full "
                     "document was written for this run (--no-full-document)"),
        },
        "unrecovered": None,
    }

    payload = _contract.report(
        tool="apk_surface",
        target=manifest.get("package") if manifest else os.path.basename(path),
        status="completed",
        summary="%s: %d finding(s); %d DEX, %d classes, %d strings scanned, %d credential-shaped literal(s)."
                % (manifest.get("package") if manifest else os.path.basename(path), len(findings),
                   len(dexes), document["counts"]["classes"], scanned, len(secrets)),
        findings=findings,
        results=document,
        diagnostics=diagnostics,
        extra={"apk_sha256": apk_sha256, "version": "1.0.0"},
    )

    if args.json:
        print(json.dumps(payload, indent=1))
        return 0

    print("%s  %s" % (payload["target"], apk_sha256))
    print("dex: %s" % ", ".join("%s (%d classes, %d strings)"
                                % (dex["name"], dex["counts"]["classes"], dex["counts"]["strings"])
                                for dex in dexes))
    for name, state in document["dex_integrity"].items():
        print("  %-14s checksum %s, signature %s"
              % (name, "ok" if state["checksum_matches"] else "MISMATCH",
                 "ok" if state["signature_matches"] else "MISMATCH"))
    if manifest:
        print("manifest: %s, %d permission(s), debuggable=%s"
              % (manifest.get("package"), len(manifest.get("permissions") or []),
                 manifest.get("debuggable_declared")))
    for item in secrets:
        print("  secret  %-24s %-14s %s" % (item["family"], item["dex"], item["value"]))
    for note in diagnostics:
        print("  diagnostic: %s" % note)
    return 0


if __name__ == "__main__":
    sys.exit(main())
