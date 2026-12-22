#!/usr/bin/env python3
"""Check that the signed sample is the build this source produces, signed by the pin.

The signing happens outside CI, so CI cannot trust the file it is handed. What it
can do is build the app itself from the commit under test and compare. Three
verbs, because the same rules have to hold in three places and only one of them is
a test:

  entries    what the archive holds, with the signature excluded
  unsigned   the record a signing step needs: the source commit, the file's hash,
             and the digest of every entry
  check      refuse a signed build that is missing, stale, signed by another key,
             described by a manifest that does not match the file, or made of
             content this source does not produce

Why the comparison is per entry and not a whole-file hash: the signature changes
the bytes by design, and the zip writer stamps a time into each entry, so two
builds of one source have different whole-file hashes. The content of every entry
outside `META-INF/` is stable, which is the fact the check rests on.

Exit codes are distinct so the workflow can say which refusal happened:
  0 ok   2 missing   3 stale   4 fingerprint   5 content   6 manifest
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROVENANCE = os.path.join(ROOT, "data", "scripts", "apk_provenance.py")

SCHEMA_UNSIGNED = "proof-pack-unsigned/1"
SCHEMA_SIGNED = "proof-pack-signed/1"
SIGNATURE_PREFIX = "META-INF/"

OK, MISSING, STALE, FINGERPRINT, CONTENT, MANIFEST = 0, 2, 3, 4, 5, 6


def file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def entries(apk_path):
    """Every entry the archive holds, except the signature's own files.

    Sorted by name, so two builds of one source compare without caring about the
    order the packer wrote them in.
    """
    found = []
    with zipfile.ZipFile(apk_path) as archive:
        for info in archive.infolist():
            if info.filename.upper().startswith(SIGNATURE_PREFIX):
                continue
            data = archive.read(info.filename)
            found.append({"name": info.filename,
                          "bytes": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
    return sorted(found, key=lambda item: item["name"])


def signer_digests(apk_path):
    """The certificate fingerprints the file actually carries, lowercase, no colons."""
    result = subprocess.run(
        [sys.executable, PROVENANCE, "--apk", apk_path, "--json", "--no-full-document"],
        capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        raise SystemExit("could not read the signature of %s: %s"
                         % (apk_path, (result.stderr or result.stdout).strip()[:400]))
    document = json.loads(result.stdout)
    provenance = (document.get("results") or document).get("provenance") or {}
    return sorted({item["sha256"].replace(":", "").lower()
                   for item in provenance.get("signers") or []})


def normalise(digest):
    return (digest or "").replace(":", "").lower()


def say(message, annotation=None):
    print(message)
    if annotation and os.environ.get("GITHUB_ACTIONS"):
        print("::error title=%s::%s" % (annotation, message))


def verb_entries(args):
    listing = entries(args.apk)
    if args.json:
        print(json.dumps({"apk": os.path.basename(args.apk),
                          "sha256": file_digest(args.apk),
                          "bytes": os.path.getsize(args.apk),
                          "entries": listing}, indent=1))
        return OK
    for item in listing:
        print("%-40s %8d  %s" % (item["name"], item["bytes"], item["sha256"]))
    return OK


def verb_unsigned(args):
    document = {
        "schema": SCHEMA_UNSIGNED,
        "source_commit": args.source_commit,
        "apk": {"name": os.path.basename(args.apk),
                "bytes": os.path.getsize(args.apk),
                "sha256": file_digest(args.apk)},
        "excluded": [SIGNATURE_PREFIX],
        "entries": entries(args.apk),
        "toolchain": {"build_tools": args.build_tools, "platform": args.platform},
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=1)
        handle.write("\n")
    print("wrote %s: %d entries, sha256 %s"
          % (args.out, len(document["entries"]), document["apk"]["sha256"]))
    return OK


def verb_check(args):
    # 1. Missing: nothing has been signed for any source yet.
    if not os.path.isfile(args.signed):
        say("no signed build for this source: %s is not in the tree. Build the "
            "unsigned APK with scripts/build_proof_pack_sample_apk.sh --unsigned, "
            "sign it with scripts/sign_proof_pack_sample.sh, commit sample.apk and "
            "signed.json together, and run this again." % args.signed,
            "no signed build")
        return MISSING
    if not os.path.isfile(args.manifest):
        say("no signed build for this source: %s is missing, so the signed APK has "
            "nothing to say about which commit and which build it came from. Sign "
            "the artefact with scripts/sign_proof_pack_sample.sh and commit "
            "signed.json beside sample.apk." % args.manifest,
            "no signed build manifest")
        return MISSING
    with open(args.manifest, encoding="utf-8") as handle:
        manifest = json.load(handle)

    # 2. Stale: signed, but for a different source than the one being built.
    recorded_commit = (manifest.get("source_commit") or "").strip()
    if recorded_commit != args.source_commit:
        say("the signed build is stale: %s was signed for app source %s, and this "
            "tree's app source is %s. Sign the artefact from this source; do not "
            "reuse the old sample."
            % (os.path.basename(args.manifest), recorded_commit or "(no commit recorded)",
               args.source_commit),
            "stale signed build")
        return STALE

    # 3. The key. A build signed by another key is not this case's build.
    with open(args.signer, encoding="utf-8") as handle:
        pinned = normalise(json.load(handle)["sha256"])
    observed = signer_digests(args.signed)
    if observed != [pinned]:
        say("the signed build is not signed by the pinned test key: the file carries "
            "%s, and %s pins %s. Refusing to install it."
            % (", ".join(observed) or "(no signer found)", os.path.basename(args.signer), pinned),
            "wrong signer")
        return FINGERPRINT

    # 4. The manifest and the file have to be about each other.
    recorded = normalise((manifest.get("signed") or {}).get("sha256"))
    actual = file_digest(args.signed)
    if recorded != actual:
        say("%s and %s disagree: the manifest records %s and the file is %s. One of "
            "them was replaced without the other."
            % (os.path.basename(args.manifest), os.path.basename(args.signed),
               recorded or "(no hash recorded)", actual),
            "manifest does not match the file")
        return MANIFEST

    # 5. The content. This is the check the signature cannot make for us.
    if not os.path.isfile(args.unsigned):
        say("the unsigned build for this source is not here (%s), so there is "
            "nothing to compare the signed content with." % args.unsigned,
            "no unsigned build")
        return MISSING
    signed_entries = {item["name"]: item["sha256"] for item in entries(args.signed)}
    unsigned_entries = {item["name"]: item["sha256"] for item in entries(args.unsigned)}
    for name in sorted(set(signed_entries) | set(unsigned_entries)):
        if signed_entries.get(name) != unsigned_entries.get(name):
            say("the signed build is not the content this source produces: entry %s "
                "is %s in the signed build and %s in the build this run made. The "
                "source changed without a re-sign, or the signed file is not from "
                "this source." % (name, signed_entries.get(name) or "(absent)",
                                  unsigned_entries.get(name) or "(absent)"),
                "signed content differs from the source build")
            return CONTENT

    print("the signed build is this source's build, signed by the pinned test key "
          "(%s), %d entries compared and all equal" % (pinned, len(signed_entries)))
    return OK


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    verbs = parser.add_subparsers(dest="verb", required=True)

    entries_parser = verbs.add_parser("entries",
                                      help="list the archive's entries, signature excluded")
    entries_parser.add_argument("--apk", required=True)
    entries_parser.add_argument("--json", action="store_true")
    entries_parser.set_defaults(handler=verb_entries)

    unsigned_parser = verbs.add_parser("unsigned", help="write the record a signing step needs")
    unsigned_parser.add_argument("--apk", required=True)
    unsigned_parser.add_argument("--source-commit", required=True)
    unsigned_parser.add_argument("--build-tools", default="")
    unsigned_parser.add_argument("--platform", default="")
    unsigned_parser.add_argument("--out", required=True)
    unsigned_parser.set_defaults(handler=verb_unsigned)

    check_parser = verbs.add_parser("check", help="refuse a signed build CI cannot vouch for")
    check_parser.add_argument("--signed", required=True)
    check_parser.add_argument("--manifest", required=True)
    check_parser.add_argument("--unsigned", required=True)
    check_parser.add_argument("--source-commit", required=True)
    check_parser.add_argument("--signer", required=True)
    check_parser.set_defaults(handler=verb_check)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
