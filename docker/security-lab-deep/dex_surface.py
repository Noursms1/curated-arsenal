#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read one Android package with androguard and print a JSON summary.

Runs inside `curated-arsenal/security-lab-deep`, with the package read-only at
`/target/<name>` and `/out` the only writable path. It takes exactly one
argument, the package, and it is never given anything else.

What it answers, question by question:

  components  the manifest as Android reads it: every activity, service,
              receiver, provider and alias, whether it is exported, the permission
              that guards it, and the actions it answers;
  behaviour   the DEX tables - classes, methods, strings - and the
              credential-shaped literals, each attributed to the DEX it sits in;
  signing     the certificate the package carries: subject, issuer, serial,
              validity and algorithm. Whether the signature *verifies* is a
              different question, answered by apksigner, which this image does
              not have; the summary says so rather than implying it.

The manifest is read from the archive directly, as a compiled AXML or as plain
XML, so a package androguard's own `APK` object refuses to open is still read for
its components. The `APK` object is used for what only it gives: the package
identity and the certificate. A stage that fails is reported as failed, never as
an empty result, because a package whose certificate could not be read is not a
package without a certificate.

Every list is capped and each cap says how much it cut.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

from loguru import logger

logger.remove()

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
ANDROID = "{http://schemas.android.com/apk/res/android}"
COMPONENT_LIMIT = 200
LITERAL_LIMIT = 60
PACKAGE_LIMIT = 40

# Credential-shaped literals. Each one is a shape a scanner can name; none of
# them is a claim that the literal is live, and the summary says so.
LITERAL_SHAPES = (
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"xox[abpsr]-[0-9A-Za-z\-]{10,}")),
    ("stripe_key", re.compile(r"\b(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{16,}")),
    ("google_oauth_client", re.compile(r"[0-9]{12}-[0-9a-z]{32}\.apps\.googleusercontent\.com")),
    ("bearer_literal", re.compile(r"\bBearer\s+[A-Za-z0-9\-_\.]{20,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_root(archive):
    """The manifest as an ElementTree root, from a compiled AXML or plain XML.

    androguard's `APK` object parses the manifest on construction and refuses a
    package whose manifest it does not like; the components are still in the
    bytes, so this reads them from the archive itself and says which form it was.
    """
    try:
        data = archive.read("AndroidManifest.xml")
    except KeyError:
        return None, "the archive carries no AndroidManifest.xml"
    if data[:4] == b"\x03\x00\x08\x00":
        try:
            from androguard.core.axml import AXMLPrinter
            printer = AXMLPrinter(data)
            text = printer.get_xml()
            if isinstance(text, bytes):
                text = text.decode("utf-8", "replace")
            return ET.fromstring(text), "compiled AXML"
        except Exception as exc:  # noqa: BLE001
            return None, "the compiled manifest did not parse: %s: %s" % (
                type(exc).__name__, exc)
    try:
        return ET.fromstring(data.decode("utf-8", "replace")), "plain XML"
    except ET.ParseError as exc:
        return None, "the manifest is neither AXML nor XML: %s" % exc


def _flag(value):
    if value is None:
        return None
    return str(value).strip().lower() in ("true", "1")


def components(root):
    """Every declared component with what guards it and what it answers."""
    rows = []
    if root is None:
        return rows, {}
    application = root.find("application")
    if application is None:
        return rows, {}
    counts = {}
    for element in application:
        tag = element.tag.split("}")[-1]
        if tag not in COMPONENT_TAGS:
            continue
        counts[tag] = counts.get(tag, 0) + 1
        filters = []
        for child in element:
            if child.tag.split("}")[-1] != "intent-filter":
                continue
            entry = {"priority": child.get(ANDROID + "priority"), "actions": [],
                     "categories": [], "data": []}
            for node in child:
                name = node.tag.split("}")[-1]
                if name == "action":
                    entry["actions"].append(node.get(ANDROID + "name"))
                elif name == "category":
                    entry["categories"].append(node.get(ANDROID + "name"))
                elif name == "data":
                    entry["data"].append({k.split("}")[-1]: v for k, v in node.attrib.items()})
            filters.append(entry)
        rows.append({
            "tag": tag,
            "name": element.get(ANDROID + "name"),
            "exported": _flag(element.get(ANDROID + "exported")),
            "permission": element.get(ANDROID + "permission"),
            "read_permission": element.get(ANDROID + "readPermission"),
            "write_permission": element.get(ANDROID + "writePermission"),
            "authorities": element.get(ANDROID + "authorities"),
            "intent_filters": filters,
        })
    return rows, counts


def permissions(root):
    """The permissions the manifest asks for, and the ones it defines."""
    if root is None:
        return [], []
    asked = [element.get(ANDROID + "name") for element in root
             if element.tag.split("}")[-1] == "uses-permission"]
    defined = [element.get(ANDROID + "name") for element in root
               if element.tag.split("}")[-1] == "permission"]
    return [name for name in asked if name], [name for name in defined if name]


def build_flags(root):
    """The application-level flags a hunt reads, as the manifest states them."""
    if root is None:
        return {}
    application = root.find("application")
    if application is None:
        return {}
    return {
        "debuggable": _flag(application.get(ANDROID + "debuggable")),
        "allow_backup": _flag(application.get(ANDROID + "allowBackup")),
        "uses_cleartext": _flag(application.get(ANDROID + "usesCleartextTraffic")),
        "network_security_config": application.get(ANDROID + "networkSecurityConfig"),
    }


def dex_tables(archive):
    """Per-DEX tables and the credential-shaped literals, attributed to their DEX.

    The literal is attributed to the DEX it sits in, not to the class that holds
    it. Resolving the owning class means walking every class's code items, which
    on a 46,000-class package is minutes of work for a line of context; the DEX it
    sits in is what separates a key in the app's own code from a key in the
    advertising SDK bundled with it, and that is the ambiguity worth resolving.
    The summary says `owner_resolved: false` so nothing reads as more than it is.
    """
    from androguard.core.dex import DEX

    names = sorted((name for name in archive.namelist()
                    if re.fullmatch(r"classes\d*\.dex", name)),
                   key=lambda name: (len(name), name))
    classes = methods = strings = 0
    literals = []
    packages = {}
    per_dex = []
    for index, name in enumerate(names):
        blob = archive.read(name)
        dex = DEX(blob)
        dex_classes = list(dex.get_classes())
        classes += len(dex_classes)
        methods += len(list(dex.get_methods()))
        pool = list(dex.get_strings())
        strings += len(pool)
        local = {}
        for cls in dex_classes:
            package = str(cls.get_name()).rsplit("/", 1)[0]
            packages[package] = packages.get(package, 0) + 1
            local[package] = local.get(package, 0) + 1
        found = 0
        for literal in pool:
            text = literal.get_value() if hasattr(literal, "get_value") else str(literal)
            for shape, pattern in LITERAL_SHAPES:
                if pattern.search(text or ""):
                    literals.append({"shape": shape, "dex": name, "dex_index": index,
                                     "literal": (text or "")[:120]})
                    found += 1
                    break
        top = sorted(local.items(), key=lambda row: row[1], reverse=True)[:3]
        per_dex.append({"dex": name, "index": index, "bytes": len(blob),
                        "classes": len(dex_classes), "strings": len(pool),
                        "literals": found, "top_packages": [pkg for pkg, _n in top]})
    top = sorted(packages.items(), key=lambda row: row[1], reverse=True)[:PACKAGE_LIMIT]
    return {
        "dex_files": len(names),
        "dex_bytes": sum(row["bytes"] for row in per_dex),
        "classes": classes,
        "methods": methods,
        "string_constants": strings,
        "per_dex": per_dex,
        "packages": [{"package": pkg, "classes": count} for pkg, count in top],
        "packages_total": len(packages),
        "literals": literals[:LITERAL_LIMIT],
        "literals_total": len(literals),
        "literals_cut": max(0, len(literals) - LITERAL_LIMIT),
        "owner_resolved": False,
        "literal_note": "each literal is attributed to the DEX it sits in and to that DEX's "
                        "largest packages; the owning class is not resolved here",
    }


def signing(apk, path):
    """The certificate the package carries, and which signing files are present."""
    out = {"certificates": [], "signing_block": {}, "v1_files": []}
    if apk is not None:
        try:
            for cert in apk.get_certificates() or []:
                der = cert.dump()
                out["certificates"].append({
                    "subject": cert.subject.human_friendly,
                    "issuer": cert.issuer.human_friendly,
                    "serial": str(cert.serial_number),
                    "not_valid_before": str(cert["tbs_certificate"]["validity"]["not_before"].native),
                    "not_valid_after": str(cert["tbs_certificate"]["validity"]["not_after"].native),
                    "signature_algorithm": str(cert["signature_algorithm"]["algorithm"].native),
                    "public_key_algorithm": str(
                        cert["tbs_certificate"]["subject_public_key_info"]["algorithm"]["algorithm"].native),
                    "sha256": hashlib.sha256(der).hexdigest(),
                    "bytes": len(der),
                })
        except Exception as exc:  # noqa: BLE001
            out["certificates_error"] = "%s: %s" % (type(exc).__name__, exc)
    try:
        with zipfile.ZipFile(path) as archive:
            out["v1_files"] = [name for name in archive.namelist()
                               if name.startswith("META-INF/")
                               and name.upper().endswith((".RSA", ".DSA", ".EC"))]
    except Exception as exc:  # noqa: BLE001
        out["v1_error"] = "%s: %s" % (type(exc).__name__, exc)
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 65536))
            tail = handle.read()
        out["signing_block"]["v2_or_v3_present"] = b"APK Sig Block 42" in tail
    except OSError as exc:
        out["signing_block"]["error"] = str(exc)
    out["signing_block"]["note"] = (
        "presence of a signing block is not a verified signature; apksigner is not in "
        "this image, so nothing here says the signature validates")
    return out


def main(argv):
    if len(argv) != 2:
        print(json.dumps({"reader": "dex_surface",
                          "error": "usage: dex_surface.py <package>"}))
        return 2
    path = argv[1]
    summary = {
        "reader": "dex_surface",
        "input": {"name": os.path.basename(path), "bytes": os.path.getsize(path),
                  "sha256": _sha256(path)},
        "stages": {},
        "package": {},
    }

    apk = None
    try:
        from androguard.core.apk import APK
        apk = APK(path, raw=False)
        summary["package"] = {
            "name": apk.get_package(),
            "version_name": apk.get_androidversion_name(),
            "version_code": apk.get_androidversion_code(),
            "min_sdk": apk.get_min_sdk_version(),
            "target_sdk": apk.get_target_sdk_version(),
        }
        summary["stages"]["package"] = "ok"
    except Exception as exc:  # noqa: BLE001
        summary["stages"]["package"] = "failed: %s: %s" % (type(exc).__name__, exc)

    try:
        with zipfile.ZipFile(path) as archive:
            root, form = manifest_root(archive)
            summary["manifest"] = {"form": form, "flags": build_flags(root)}
            rows, counts = components(root)
            asked, defined = permissions(root)
            summary["permissions"] = asked
            summary["permissions_defined"] = defined
            summary["components"] = {"items": rows[:COMPONENT_LIMIT], "total": len(rows),
                                     "cut": max(0, len(rows) - COMPONENT_LIMIT),
                                     "counts": counts}
            summary["stages"]["components"] = "ok" if root is not None else "failed"
            try:
                summary["dex"] = dex_tables(archive)
                summary["stages"]["dex"] = "ok"
            except Exception as exc:  # noqa: BLE001
                summary["dex"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
                summary["stages"]["dex"] = "failed"
            names = archive.namelist()
            summary["archive"] = {"entries": len(names),
                                  "has_resources": "resources.arsc" in names,
                                  "native_libraries": sum(1 for n in names if n.endswith(".so"))}
    except Exception as exc:  # noqa: BLE001
        summary["archive"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
        summary["stages"]["components"] = "failed"

    try:
        summary["signing"] = signing(apk, path)
        summary["stages"]["signing"] = "ok"
    except Exception as exc:  # noqa: BLE001
        summary["signing"] = {"error": "%s: %s" % (type(exc).__name__, exc)}
        summary["stages"]["signing"] = "failed"

    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
