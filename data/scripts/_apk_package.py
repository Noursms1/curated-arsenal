# -*- coding: utf-8 -*-
"""One reading of an APK that both Android surface tools share.

`apk_deeplink_map` and `apk_version_diff` ask two different questions about the
same package - what are the ways in, and what changed between two builds - and a
second manifest reader would let the two answers drift. So the reading lives
here once, and it is built from what the catalogue already has rather than from
a new parser:

  * the compiled-XML decoder and the bounded archive reader in
    `android_manifest_audit`, which is the reader `apk_surface` already uses;
  * the DEX header, string pool, type table and class table in `apk_surface`,
    which is the reader that tool verifies its own attribution against;
  * the v1 PKCS#7 and v2/v3 signing-block parsers in `apk_provenance`, which is
    the reader that agrees with `apksigner` on real packages.

Where this module goes further than `android_manifest_audit`, and why:

  * that audit reports a component as exported only when `android:exported` is
    literally true. That is the declared answer, not the reachable one: before
    targetSdk 31 an intent filter made a component exported with no attribute at
    all, and a component with a filter and no attribute on a targetSdk-31 build
    is a manifest that will not install. This module resolves the effective
    state and names the basis it used, so a reader can disagree with it;
  * it reads every `<data>` attribute of every intent filter - scheme, host,
    port, path, pathPrefix, pathPattern, mimeType - which is what a deep link
    is, and it reads the `android:permission` on the component and on the
    application, which is the guard that decides whether "exported" means
    reachable;
  * it reads `android:enabled` and a resource-reference value, because a
    component can be exported and switched off, and `@0x7f...` is not "false".

Declared limits: this reads the manifest and the DEX string and class pools, and
nothing else. A value written as a resource reference (`@string/...`) is reported
as unresolved rather than guessed, an `<activity-alias>` reports the target it
names and not the target's own filters, and a component's runtime behaviour -
what it does with the intent it receives - is not in the manifest at all.

Nothing here opens a network connection, and nothing executes code from the
package: the file on disk is the whole input.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import zipfile

import os as _sibling_os
import sys as _sibling_sys

_sibling_sys.path.insert(0, _sibling_os.path.dirname(_sibling_os.path.abspath(__file__)))
import _contract  # noqa: E402
import android_manifest_audit as manifest_audit  # noqa: E402
import apk_provenance as provenance  # noqa: E402
import apk_surface as surface  # noqa: E402

REFUSAL_CLASSES = (
    "not_a_local_file",
    "not_an_apk",
    "too_large",
    "dex_malformed",
    "unreadable",
)

APK_LIMIT = 512 * 1024 * 1024
COMPONENT_KINDS = ("activity", "activity-alias", "service", "receiver", "provider")
ANDROID_NS = manifest_audit.ANDROID_NS
# targetSdk 31 made android:exported mandatory for a component with an intent
# filter. Below it, the filter alone exported the component.
EXPORTED_ATTRIBUTE_REQUIRED_SDK = 31
RESOURCE_REFERENCE = re.compile(r"^@0x[0-9a-fA-F]{8}$|^@[a-z]+/")


class Refusal(Exception):
    """The package could not be read, with the class the report names it by."""

    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind if kind in REFUSAL_CLASSES else "unreadable"
        self.detail = detail


def refuse(kind, detail):
    """The refusal payload a tool prints, in the shape `apk_surface` prints it."""
    return {"tool": None, "status": "refused",
            "refusal": {"class": kind, "detail": detail}}


# ---------------------------------------------------------------------------
# The container
# ---------------------------------------------------------------------------

def read_blob(path):
    """The package bytes, refusing a remote target, a missing file and an oversize one."""
    if re.match(r"^[a-z]+://", path or "", re.I):
        raise Refusal("not_a_local_file", "%r is a remote target; this reads a file on disk" % path)
    if not os.path.isfile(path):
        raise Refusal("not_a_local_file", "%r is not a file this tool can read" % path)
    if os.path.getsize(path) > APK_LIMIT:
        raise Refusal("too_large", "%r is larger than the %d byte limit" % (path, APK_LIMIT))
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as exc:
        raise Refusal("unreadable", str(exc))


def open_archive(blob, path="the package"):
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except (zipfile.BadZipFile, OSError) as exc:
        raise Refusal("not_an_apk", "%r is not a zip archive: %s" % (path, exc))
    names = archive.namelist()
    if "AndroidManifest.xml" not in names:
        raise Refusal("not_an_apk", "%r has no AndroidManifest.xml at the root" % path)
    return archive, names


def native_libraries(names):
    """Every `lib/<abi>/<name>` member, with the ABI the path declares."""
    found = []
    for name in names:
        parts = name.split("/")
        if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
            found.append({"path": name, "abi": parts[1], "name": parts[2]})
    return sorted(found, key=lambda item: (item["abi"], item["name"]))


# ---------------------------------------------------------------------------
# The manifest
# ---------------------------------------------------------------------------

def manifest_root(archive, names):
    data = manifest_audit.zip_member(archive, archive.infolist(), "AndroidManifest.xml")
    try:
        return manifest_audit.xml(data)
    except (ValueError, SyntaxError) as exc:
        raise Refusal("not_an_apk", "the AndroidManifest.xml could not be read: %s" % exc)


def _sdk_int(value):
    if value is None:
        return None
    text = str(value).strip()
    if RESOURCE_REFERENCE.match(text):
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _declared_export(node):
    value = node.get(ANDROID_NS + "exported")
    if value is None:
        return None
    if value in ("true", "false"):
        return value == "true"
    return None


def _enabled(node):
    value = node.get(ANDROID_NS + "enabled")
    if value in ("true", "false"):
        return value == "true"
    return True


def effective_export(kind, node, target_sdk):
    """Whether an unprivileged app can reach this component, and on what basis.

    The declared attribute is the strongest answer. Without it the filter decides:
    before targetSdk 31 an intent filter exported the component, and on 31+ the
    manifest is invalid rather than quietly unexported, so it is reported as a
    filter that exported it with the build flagged.
    """
    declared = _declared_export(node)
    filters = node.findall("intent-filter")
    if declared is not None:
        return declared, "explicit"
    if kind == "provider":
        # A provider is not exported by having a filter; it is exported by the
        # attribute, and an absent attribute is the false case.
        return False, "provider_default_false"
    if filters:
        if target_sdk is not None and target_sdk >= EXPORTED_ATTRIBUTE_REQUIRED_SDK:
            return True, "filter_without_exported_on_target_31_or_later"
        return True, "filter_exported_before_target_31"
    return False, "no_filter_default_false"


def _value(node, name):
    value = node.get(ANDROID_NS + name)
    if value is None:
        return None
    return value


def _resolved(value):
    """A manifest value, with a resource reference marked rather than guessed."""
    if value is None:
        return None
    if RESOURCE_REFERENCE.match(str(value).strip()):
        return None
    return value


def _attribute(node, name):
    """A data attribute as written, and whether it is a resource reference.

    A reference is not dropped. Grab declares its own scheme as `@0x7f120501`,
    so dropping the reference dropped the `grab://` links entirely - the exact
    case the map exists for. The raw reference travels, the link stays, and the
    attribute is named in `unresolved` so a reader knows which part is a name
    this tool could not resolve without reading resources.arsc.
    """
    raw = node.get(ANDROID_NS + name)
    if raw is None:
        return None, False
    if RESOURCE_REFERENCE.match(str(raw).strip()):
        return raw, True
    return raw, False


def intent_filters(node):
    """Every filter a component declares, with the data each one carries."""
    filters = []
    for filter_node in node.findall("intent-filter"):
        data = []
        for item in filter_node.findall("data"):
            record = {}
            unresolved = []
            for key, name in (("scheme", "scheme"), ("host", "host"), ("port", "port"),
                              ("path", "path"), ("path_prefix", "pathPrefix"),
                              ("path_pattern", "pathPattern"),
                              ("path_advanced_pattern", "pathAdvancedPattern"),
                              ("mime_type", "mimeType")):
                value, is_reference = _attribute(item, name)
                record[key] = value
                if is_reference:
                    unresolved.append(key)
            record["unresolved"] = unresolved
            if any(record[key] is not None for key in ("scheme", "host", "path", "path_prefix",
                                                       "path_pattern", "path_advanced_pattern",
                                                       "mime_type")):
                data.append(record)
        filters.append({
            "actions": sorted({_resolved(action.get(ANDROID_NS + "name"))
                               for action in filter_node.findall("action")
                               if _resolved(action.get(ANDROID_NS + "name"))}),
            "categories": sorted({_resolved(category.get(ANDROID_NS + "name"))
                                  for category in filter_node.findall("category")
                                  if _resolved(category.get(ANDROID_NS + "name"))}),
            "auto_verify": filter_node.get(ANDROID_NS + "autoVerify") == "true",
            "data": data,
        })
    return filters


def render_path(data):
    """The path part of one data element, with the wildcard the attribute means."""
    if data.get("path"):
        return data["path"]
    if data.get("path_prefix"):
        return data["path_prefix"] + "*"
    if data.get("path_pattern"):
        return data["path_pattern"]
    return data.get("path_advanced_pattern")


def render_uri(data):
    """A deep link as a person reads it: scheme://host:port/path with its wildcard."""
    if not data.get("scheme"):
        return None
    uri = data["scheme"] + "://"
    if data.get("host"):
        uri += data["host"]
    if data.get("port"):
        uri += ":" + str(data["port"])
    if data.get("path"):
        uri += data["path"]
    elif data.get("path_prefix"):
        uri += data["path_prefix"] + "*"
    elif data.get("path_pattern"):
        uri += data["path_pattern"]
    elif data.get("path_advanced_pattern"):
        uri += data["path_advanced_pattern"]
    return uri


def deeplinks_of(component):
    """Every link a component declares, one per data element that names a scheme."""
    links = []
    for index, intent_filter in enumerate(component["filters"]):
        # Android merges the sibling <data> elements of one filter: a scheme in
        # one element and a host in the next address the same link. The elements
        # are still reported one link each, but the hosts and paths the filter
        # carries are listed beside the link so a split declaration is not read
        # as a link with no host.
        filter_hosts = [item["host"] for item in intent_filter["data"] if item.get("host")]
        filter_paths = [render_path(item) for item in intent_filter["data"] if render_path(item)]
        for data in intent_filter["data"]:
            if not data.get("scheme"):
                continue
            browsable = "android.intent.category.BROWSABLE" in intent_filter["categories"]
            links.append({
                "uri": render_uri(data),
                "hosts": list(dict.fromkeys(filter_hosts)) if not data.get("host") else [data["host"]],
                "paths": list(dict.fromkeys(filter_paths)),
                "unresolved": list(data.get("unresolved") or []),
                "scheme_unresolved": "scheme" in (data.get("unresolved") or []),
                "scheme": data["scheme"],
                "host": data.get("host"),
                "port": data.get("port"),
                "path": data.get("path"),
                "path_prefix": data.get("path_prefix"),
                "path_pattern": data.get("path_pattern"),
                "mime_type": data.get("mime_type"),
                "component": component["name"],
                "kind": component["kind"],
                "exported": component["exported"],
                "exported_basis": component["exported_basis"],
                "permission": component["permission"],
                "guarded": bool(component["permission"]),
                "reachable": component["exported"] and not component["permission"]
                             and component["enabled"],
                "browsable": browsable,
                "auto_verify": intent_filter["auto_verify"],
                "actions": list(intent_filter["actions"]),
                "categories": list(intent_filter["categories"]),
                "filter_index": index,
            })
    return links


def manifest_model(root):
    """The package, the SDK levels, the permissions and every component with its filters."""
    if root.tag != "manifest":
        raise Refusal("not_an_apk", "the AndroidManifest.xml root is %r, not <manifest>" % root.tag)
    app = root.find("application")
    sdk = root.find("uses-sdk")
    min_sdk = _sdk_int(sdk.get(ANDROID_NS + "minSdkVersion")) if sdk is not None else None
    target_sdk = _sdk_int(sdk.get(ANDROID_NS + "targetSdkVersion")) if sdk is not None else None
    application_permission = _resolved(app.get(ANDROID_NS + "permission")) if app is not None else None
    components = []
    if app is not None:
        for kind in COMPONENT_KINDS:
            for node in app.findall(kind):
                name = _resolved(node.get(ANDROID_NS + "name"))
                if not name:
                    continue
                exported, basis = effective_export(kind, node, target_sdk)
                enabled = _enabled(node) and _enabled(app)
                component = {
                    "kind": kind,
                    "name": name,
                    "target": _resolved(node.get(ANDROID_NS + "targetActivity")),
                    "exported": exported,
                    "exported_basis": basis,
                    "permission": _resolved(node.get(ANDROID_NS + "permission")) or application_permission,
                    "guard_source": ("component" if _resolved(node.get(ANDROID_NS + "permission"))
                                     else ("application" if application_permission else None)),
                    "enabled": enabled,
                    "authorities": _resolved(node.get(ANDROID_NS + "authorities")),
                    "filters": intent_filters(node),
                }
                component["deeplinks"] = deeplinks_of(component)
                components.append(component)
    return {
        "package": root.get("package"),
        "version_code": _sdk_int(root.get(ANDROID_NS + "versionCode")),
        "version_name": _resolved(root.get(ANDROID_NS + "versionName")),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "application_permission": application_permission,
        "permissions": sorted({_resolved(node.get(ANDROID_NS + "name"))
                               for node in root.findall("uses-permission")
                               if _resolved(node.get(ANDROID_NS + "name"))}),
        "permissions_declared": sorted({_resolved(node.get(ANDROID_NS + "name"))
                                        for node in root.findall("permission")
                                        if _resolved(node.get(ANDROID_NS + "name"))}),
        "components": components,
    }


# ---------------------------------------------------------------------------
# The DEX, read through apk_surface
# ---------------------------------------------------------------------------

def dex_facts(archive, names, include_strings=False):
    """Each DEX's hashes, classes and (optionally) its whole string pool."""
    dex_names = sorted((name for name in names if surface.DEX_NAME.match(name)),
                       key=lambda name: (len(name), name))
    if not dex_names:
        raise Refusal("not_an_apk", "the package carries no classes.dex")
    facts = []
    for name in dex_names:
        try:
            parsed = surface.parse_dex(name, archive.read(name))
        except surface.DexError as failure:
            raise Refusal(failure.kind, failure.detail)
        record = {
            "name": parsed["name"],
            "sha256": parsed["sha256"],
            "version": parsed["version"],
            "counts": parsed["counts"],
            "checksum_matches": parsed["checksum"]["matches"],
            "signature_matches": parsed["signature"]["matches"],
            "classes": [item for item in parsed["classes"] if item],
        }
        if include_strings:
            record["strings"] = parsed["strings"]
        facts.append(record)
    return facts


# ---------------------------------------------------------------------------
# The signature, read through apk_provenance
# ---------------------------------------------------------------------------

SIGNING_SCHEMES = ((0x7109871A, "v2"), (0xF05368C0, "v3"), (0x1B93AD61, "v3.1"))
V1_FILE = re.compile(r"^META-INF/[^/]+\.(?:RSA|DSA|EC)$", re.I)


def signing_facts(blob, archive):
    """Which schemes the container carries, and whose certificate signs it.

    The certificates are parsed and fingerprinted by `apk_provenance`; the
    digests are not re-verified here, because a diff needs identity and not a
    second provenance verdict. `digest_verified` says so rather than leaving a
    reader to assume a check that did not run.
    """
    diagnostics = []
    schemes = []
    signers = []
    seen = {}

    def add(certificate_der, scheme):
        try:
            certificate = provenance.parse_certificate(certificate_der)
        except provenance.Malformed as failure:
            diagnostics.append({"check": "signing", "message": str(failure.detail)})
            return
        fingerprint = certificate["sha256"]
        if fingerprint not in seen:
            seen[fingerprint] = {"sha256": fingerprint, "subject": certificate.get("subject"),
                                 "issuer": certificate.get("issuer"), "schemes": []}
            signers.append(seen[fingerprint])
        if scheme not in seen[fingerprint]["schemes"]:
            seen[fingerprint]["schemes"].append(scheme)

    for name in archive.namelist():
        if V1_FILE.match(name):
            if "v1" not in schemes:
                schemes.append("v1")
            try:
                block = provenance.parse_pkcs7(archive.read(name))
            except provenance.Malformed as failure:
                diagnostics.append({"check": "signing", "message": "%s: %s" % (name, failure.detail)})
                continue
            for certificate in block.get("certificates") or []:
                add(certificate, "v1")

    try:
        eocd = provenance._eocd(blob)
        signing_block = provenance._signing_block(blob, eocd)
    except provenance.Malformed as failure:
        diagnostics.append({"check": "signing", "message": failure.detail})
        signing_block = None
    if signing_block:
        for scheme_id, scheme in SIGNING_SCHEMES:
            value = signing_block["pairs"].get(scheme_id)
            if value is None:
                continue
            schemes.append(scheme)
            try:
                records = provenance.parse_scheme_block(value, scheme)
            except provenance.Malformed as failure:
                diagnostics.append({"check": "signing", "message": "%s: %s" % (scheme, failure.detail)})
                continue
            for record in records:
                for certificate in record.get("certificates") or []:
                    add(certificate, scheme)

    return {
        "schemes": schemes,
        "signers": signers,
        "digest_verified": False,
        "note": ("the certificate each scheme carries, parsed and fingerprinted; the digests are "
                 "not re-verified here - apk_provenance is the tool that does that"),
    }, diagnostics


# ---------------------------------------------------------------------------
# The whole package
# ---------------------------------------------------------------------------

def read_package(path, include_strings=False):
    """Everything the two surface tools need, read once."""
    blob = read_blob(path)
    archive, names = open_archive(blob, path)
    with archive:
        root = manifest_root(archive, names)
        model = manifest_model(root)
        dexes = dex_facts(archive, names, include_strings=include_strings)
        signing, diagnostics = signing_facts(blob, archive)
        libraries = native_libraries(names)
        members = len(names)
    return {
        "path": path,
        "apk": {"sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob),
                "members": members},
        "manifest": model,
        "dex": dexes,
        "signing": signing,
        "native_libraries": libraries,
        "diagnostics": diagnostics,
    }


def read_record(path):
    """A record written by an earlier run, read back for comparison."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError) as exc:
        raise Refusal("unreadable", "%r is not a record this tool can read: %s" % (path, exc))
    if not isinstance(payload, dict) or payload.get("record_version") != RECORD_VERSION:
        raise Refusal("unreadable",
                      "%r is not an apk surface record (record_version %s)"
                      % (path, RECORD_VERSION))
    return payload


RECORD_VERSION = 1


def surface_record(package):
    """The stable JSON a later run compares against.

    Stable means: sorted where order carries no meaning, no timestamps, no paths
    and no run ids, so the same package read twice produces the same bytes and a
    diff of two records is a diff of two builds rather than of two runs.
    """
    model = package["manifest"]
    components = []
    for component in sorted(model["components"], key=lambda item: (item["kind"], item["name"] or "")):
        components.append({
            "kind": component["kind"],
            "name": component["name"],
            "exported": component["exported"],
            "exported_basis": component["exported_basis"],
            "permission": component["permission"],
            "enabled": component["enabled"],
            "authorities": component["authorities"],
            "actions": sorted({action for intent_filter in component["filters"]
                               for action in intent_filter["actions"]}),
            "categories": sorted({category for intent_filter in component["filters"]
                                  for category in intent_filter["categories"]}),
            "deeplinks": sorted({link["uri"] for link in component["deeplinks"] if link["uri"]}),
        })
    return {
        "record_version": RECORD_VERSION,
        "package": model["package"],
        "version_code": model["version_code"],
        "version_name": model["version_name"],
        "min_sdk": model["min_sdk"],
        "target_sdk": model["target_sdk"],
        "application_permission": model["application_permission"],
        "apk": {"sha256": package["apk"]["sha256"], "size": package["apk"]["size"]},
        "signing": package["signing"],
        "permissions": list(model["permissions"]),
        "permissions_declared": list(model["permissions_declared"]),
        "components": components,
        "deeplinks": sorted({link["uri"] for component in model["components"]
                             for link in component["deeplinks"] if link["uri"]}),
        "native_libraries": [item["path"] for item in package["native_libraries"]],
        "dex": {"count": len(package["dex"]), "names": [item["name"] for item in package["dex"]]},
    }


def count_reads():
    """Install the read counter before the first read, as every local tool does."""
    _contract.count_reads()
