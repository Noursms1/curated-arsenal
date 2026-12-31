#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Certify a package pulled from a Google Play install, split by split.

Why this exists. A mirror publishes a file and a hash of that file, so a hash that
matches the mirror proves only that the download is what the mirror shows. It says
nothing about whose key signed the package. What ties a package to a vendor is the
signing certificate, in full: the SHA-256 fingerprint of the certificate, not the
common name, which anyone can put in a certificate.

This reads the files that `adb pull` produced for one package id - the base APK and
every split - and writes one record: the package id the base declares, the
versionCode and versionName the install reported, every file's name, size, md5 and
sha256, the number of splits, and the full signing certificate fingerprint taken
from the base APK's own signature. It refuses rather than guesses: a file that does
not exist, a base that does not declare the expected package, a signature that does
not verify, or two files that carry different signers all stop the record.

What it does not do: it runs no adb command, opens no network connection, and
installs nothing. The pull is the operator's step and its output is the input here.

Usage:
  python3 certify_play_install.py \\
      --package com.example.app --version-code 1234 --version-name 1.2.3 \\
      --base base.apk --split split_config.arm64_v8a.apk --split split_config.xxhdpi.apk \\
      --out record.json
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROVENANCE = os.path.join(os.environ.get("ARSENAL_REPO", "/workspace/repo"), "data", "scripts", "apk_provenance.py")


def digest(path):
    sha = hashlib.sha256()
    md5 = hashlib.md5()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest(), os.path.getsize(path)


def provenance(path):
    """The base APK's own provenance verdict, from the repository's own tool."""
    completed = subprocess.run(
        [sys.executable, PROVENANCE, "--apk", path, "--json", "--no-full-document"],
        capture_output=True, text=True,
    )
    if completed.returncode != 0:
        raise SystemExit("provenance refused the base APK: %s" % (completed.stdout or completed.stderr).strip())
    return json.loads(completed.stdout)["results"]["provenance"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--package", required=True, help="the package id the install is for")
    parser.add_argument("--version-code", required=True, help="versionCode as the install reported it")
    parser.add_argument("--version-name", required=True, help="versionName as the install reported it")
    parser.add_argument("--base", required=True, help="the pulled base.apk")
    parser.add_argument("--split", action="append", default=[], help="a pulled split, repeatable")
    parser.add_argument("--out", help="write the record here as well as to stdout")
    args = parser.parse_args(argv)

    files = [args.base] + list(args.split)
    missing = [path for path in files if not os.path.isfile(path)]
    if missing:
        raise SystemExit("missing pulled file(s): %s" % ", ".join(missing))

    base = provenance(args.base)
    if not base["checks"].get("signature_verified"):
        raise SystemExit("the base APK's signature does not verify; nothing to certify")
    declared = (base.get("apk") or {}).get("package")
    if (declared or "").strip().lower() != args.package.strip().lower():
        raise SystemExit("the base APK declares %r, not %r" % (declared, args.package))

    signers = base.get("signers") or []
    fingerprints = sorted({(s.get("sha256") or "").lower() for s in signers})
    if len(fingerprints) != 1 or not fingerprints[0]:
        raise SystemExit("the base APK carries %d distinct signer fingerprint(s); one is expected"
                         % len(fingerprints))
    fingerprint = fingerprints[0]

    entries = []
    for path in files:
        sha, md5, size = digest(path)
        entries.append({"name": os.path.basename(path), "sha256": sha, "md5": md5, "size": size,
                        "role": "base" if path == args.base else "split"})

    # Every split is signed by the same key as the base when the install is genuine,
    # so a split whose certificate differs is named rather than averaged in.
    for path in args.split:
        split_prov = provenance(path)
        split_signers = sorted({(s.get("sha256") or "").lower() for s in (split_prov.get("signers") or [])})
        if split_signers != [fingerprint]:
            raise SystemExit("%s is signed by %s, not by the base's %s"
                             % (os.path.basename(path), split_signers, fingerprint))

    record = {
        "package": args.package,
        "version_code": args.version_code,
        "version_name": args.version_name,
        "certified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "source": "Google Play install, pulled with adb (pm path, then adb pull of every returned path)",
        "split_count": len(args.split),
        "split_names": [os.path.basename(path) for path in args.split],
        "file_count": len(entries),
        "files": entries,
        "signing_certificate": {
            "sha256": fingerprint,
            "common_name": ((signers[0].get("subject") or {}).get("CN") if signers else None),
            "note": "the full certificate fingerprint, not the common name: the name alone proves nothing",
        },
        "verdict": "certified",
    }
    text = json.dumps(record, indent=2, ensure_ascii=False)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
