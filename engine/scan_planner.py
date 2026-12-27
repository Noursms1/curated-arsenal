# -*- coding: utf-8 -*-
"""Decide which tools run for a target, and with what arguments.

Kept separate from app.py so the selection rules are testable without HTTP.
Nothing here starts a process: it returns plans, and app.py runs each plan
through engine.runner after the scope check.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlsplit

MAX_TOOLS_PER_SCAN = 5

# Tools that need arguments we cannot infer from a single target.
SKIP_KEYWORDS = (
    "ipv6_", "snmp", "tcp_connect", "tcp_port", "dns_axfr", "cidr", "subnet",
    "wallet", "eth_", "evm_", "erc20", "token_", "jwt", "hash", "decoder",
    "base64", "signature", "malware", "gas_price", "contract", "reentrancy",
    "url_extractor", "yara", "password_hash", "calculator",
)

DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# A target that is a file rather than a host. The static build tools read a
# local artefact, so this is the shape they take.
ARTEFACT_SUFFIXES = (
    ".apk", ".aab", ".apks", ".xapk", ".ipa", ".appx", ".msix", ".exe", ".dll", ".elf",
)
PATH_PREFIXES = ("/", "./", "../", "~/", ".\\", "..\\")

# A path that is itself the binary a native reader wants, rather than an archive
# holding one.
BINARY_SUFFIXES = (".so", ".elf", ".dylib", ".macho", ".dll", ".exe")

# The asset types HackerOne lets a program list that a hostname scan cannot
# reach, and the tool that speaks to each one.
SOURCE_ASSET_KEYS = frozenset({"sourcecode"})
APK_ASSET_KEYS = frozenset({"androidapk"})
IPA_ASSET_KEYS = frozenset({"iosipa"})
STORE_ASSET_KEYS = frozenset(
    {
        "androidplaystore",
        "iosappstore",
        "iostestflight",
        "windowsmicrosoftstore",
        "googleplayappid",
        "applestoreappid",
    }
)

# A target that is one of the program's own store ids: the type names HackerOne
# uses, and the tool here that can read that artefact.
STORE_ASSET_TOOLS = {
    "GOOGLE_PLAY_APP_ID": "android_manifest_audit",
    "APPLE_STORE_APP_ID": "ios_app_plist_audit",
}
REASON_LIMIT = 170


def detect_target_type(target: str) -> str:
    """One of: url, ip, domain, unknown."""
    value = (target or "").strip()
    if not value:
        return "unknown"
    if re.match(r"^https?://", value, re.IGNORECASE):
        return "url"
    if IPV4_RE.match(value) or ":" in value:
        return "ip"
    if DOMAIN_RE.match(value.lower()):
        return "domain"
    return "unknown"


def host_of(target: str) -> str:
    """Bare host from any accepted target shape."""
    value = (target or "").strip()
    if "://" in value:
        return (urlsplit(value).hostname or "").lower()
    return value.split("/")[0].split(":")[0].lower()


def _skip(tool: Dict[str, Any]) -> bool:
    haystack = "%s %s" % (tool.get("id", "").lower(), tool.get("name", "").lower())
    return any(keyword in haystack for keyword in SKIP_KEYWORDS)


# A tool whose own usage line requires an artefact cannot read a host. The usage
# string is the tool's own statement of what it needs, so it is read from there
# rather than guessed from a name. bundle_extract, sourcemap_recover and
# string_table_decode each say "--bundle" and each exited 2 when a host was
# handed to them, which is a plan that cannot run being counted as a check.
ARTEFACT_FLAGS = ("--bundle", "--apk", "--ipa", "--plist", "--manifest", "--tree")


# Tools that derive a provider's hostname from the target - a bucket name built
# out of the domain - and then query hosts the run's own target list does not
# contain. net_guard refuses those by design ("this application's guard refused
# 'stock.adobe.com.s3.amazonaws.com': this run's target list does not include
# it"), so planning one against a single host spends a slot on a row that reads
# not-checked, which looks like coverage and is not. They are offered only for a
# target that is itself the provider's host.
PROVIDER_DERIVING_TOOLS = frozenset({"cloud_assets_v66", "s3_buckets_v84", "azure_blob_v100"})


def derives_provider_host(tool: Dict[str, Any]) -> bool:
    """Whether this tool would query hosts the run's target list does not hold."""
    return str(tool.get("id") or "") in PROVIDER_DERIVING_TOOLS


def needs_artefact(tool: Dict[str, Any]) -> bool:
    """Whether this tool's own usage says it needs a file rather than a target."""
    usage = str(tool.get("usage") or "")
    return any(flag in usage for flag in ARTEFACT_FLAGS)


def plan_for_target(
    target: str, tools: Sequence[Dict[str, Any]], limit: int = MAX_TOOLS_PER_SCAN
) -> List[Dict[str, Any]]:
    """Pick compatible tools for a target and give each its argv.

    Returns a list of {"tool", "argv"} in registry order, capped at limit.
    """
    target_type = detect_target_type(target)
    if target_type == "unknown":
        return []
    host = host_of(target)
    wanted_categories = {
        "domain": {"recon", "network", "web"},
        "ip": {"network"},
        "url": {"web"},
    }[target_type]
    plans: List[Dict[str, Any]] = []
    seen_bases = set()
    for tool in tools:
        if tool.get("deprecated") or _skip(tool):
            continue
        category = (tool.get("category") or "").lower()
        name = (tool.get("name") or "").lower()
        if category not in wanted_categories:
            if not (target_type == "ip" and "port" in name):
                continue
        # This is the path the Scanner's Smart scan takes, and it was the one
        # that still handed a host to bundle_extract, sourcemap_recover and
        # string_table_decode: each declares --bundle in its own usage line and
        # each exited 2. A plan that cannot run is not a check of the target.
        if needs_artefact(tool):
            continue
        if derives_provider_host(tool):
            continue
        base = re.split(r"[_ ]", (tool.get("id") or "").lower())[0]
        if base in seen_bases:
            continue
        argv = _argv_for(tool, host, target, target_type)
        if argv is None:
            continue
        seen_bases.add(base)
        plans.append({"tool": tool, "argv": argv})
        if len(plans) >= limit:
            break
    return plans


def _argv_for(
    tool: Dict[str, Any], host: str, target: str, target_type: str
) -> Optional[List[str]]:
    name = (tool.get("name") or "").lower()
    tool_id = (tool.get("id") or "").lower()
    haystack = name + " " + tool_id
    if "axfr" in haystack:
        return None  # needs a nameserver plus a domain
    # A URL is only right for a tool that speaks HTTP. It was handed to anything
    # with "scanner" in its name, so a port scanner got "https://x.ai" and then
    # tried to resolve that as a hostname.
    category = (tool.get("category") or "").lower()
    wants_url = category in ("web", "api")
    if wants_url:
        if target_type == "url" or "/" in target:
            return [target if target.lower().startswith(("http://", "https://")) else "https://" + target]
        return ["https://" + host]
    return [host]


# --------------------------------------------------------------------------
# The suggestion panel: which tools fit this target, and why
# --------------------------------------------------------------------------
ROLE_TEXT = {
    "url": "web target",
    "domain": "domain target",
    "ip": "IP target",
    "file": "local file",
}

# Which registry categories can act on which target type. Written out rather
# than inferred, so a reader can see the rule that put a tool in the list.
CATEGORIES_FOR = {
    "url": ("web", "api"),
    "domain": ("recon", "network", "web"),
    "ip": ("network",),
    "file": ("build", "malware"),
}

# What leads the list for a target type, written out for the same reason. The
# panel shows eight candidates, and registry order is alphabetical by group, so
# a tool that is the standard instrument for a whole asset class ranked behind
# thirty others and was never shown.
#
# A template set was first here until 27 Dec 2026, on the argument that it asks
# every question its templates encode in one run. That argument is about a run,
# and this list is not a run: first in it is the recommendation the panel opens
# with, so a sweep whose templates say nothing about which of them this program
# accepts read as the app's advice. Nour's ruling: out, not reordered. It stays
# in the catalogue and stays selectable by id, and the gate is untouched - the
# panel still asks the run gate about every candidate before showing it as
# runnable.
LEADING_TOOLS = {
    "url": ("http_security_header_scanner", "cookie_security_analyzer"),
    "domain": ("http_security_header_scanner", "cookie_security_analyzer"),
}


def classify_target(target: str) -> str:
    """One of: url, ip, domain, file, unknown.

    The host cases come from detect_target_type, the same detector the smart
    scan uses, so the app has one answer to "what is this target". The file case
    is the one a hostname detector cannot see: a path to an artefact the static
    build tools read.
    """
    kind = detect_target_type(target)
    if kind != "unknown":
        return kind
    value = (target or "").strip()
    if not value:
        return "unknown"
    if value.lower().endswith(ARTEFACT_SUFFIXES) or value.startswith(PATH_PREFIXES):
        return "file"
    return "unknown"


def asset_key(value: Any) -> str:
    """HackerOne asset types in one spelling: sourceCode and SOURCE_CODE agree."""
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _lower_first(text: str) -> str:
    """Lowercase a leading common word; leave acronyms and names alone."""
    word = text.split(" ", 1)[0]
    if len(word) > 1 and word.isupper():
        return text
    tail = word[1:]
    if tail and tail.islower():
        return text[:1].lower() + text[1:]
    return text


def capability(tool: Dict[str, Any]) -> str:
    """What the tool does, in its own first sentence."""
    text = (tool.get("description") or "").strip()
    if not text:
        return (tool.get("name") or tool.get("id") or "").strip()
    first = re.split(r"(?<=\.)\s+", text)[0].rstrip(".")
    return _lower_first(first)


def _trim(text: str, limit: int = REASON_LIMIT) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(",;:") + "..."


def _reason(tool: Dict[str, Any], role: str) -> str:
    return _trim("%s: %s" % (role, capability(tool)))


def suggest_tools(
    target: str,
    tools: Sequence[Dict[str, Any]],
    asset_types: Iterable[Any] = (),
    limit: int = 8,
    store_asset: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Candidate tools for a typed target, each with the reason it is listed.

    Returns {"detected_type", "candidates", "notes"}. A candidate is
    {"tool", "argv", "reason", "origin"}: origin is "target" when the tool fits
    the target's own type, or "program" when it is here because the program
    lists an asset type only that tool can speak to.

    Nothing here decides permission. app.py asks the run gate about every
    candidate before showing it as runnable.
    """
    kind = classify_target(target)
    notes: List[str] = []
    candidates: List[Dict[str, Any]] = []
    seen_ids: set = set()
    store_type = str((store_asset or {}).get("type") or "").upper()
    if store_type:
        # A store id is spelled like a hostname ("com.twitter.android") but the
        # program lists it as an app, so it is treated as that app. Hostname
        # tools are not offered for it, and the tool that reads the artefact is.
        kind = store_type.lower()
    role = ROLE_TEXT.get(kind, "target")

    def add(tool: Dict[str, Any], argv: List[str], origin: str, reason: str) -> None:
        tool_id = tool.get("id")
        if not tool_id or tool_id in seen_ids or len(candidates) >= limit:
            return
        seen_ids.add(tool_id)
        candidates.append({"tool": tool, "argv": argv, "reason": reason, "origin": origin})

    # The program's own asset types first: the ones a hostname scan cannot
    # reach, so a target that fills every slot itself must not crowd them out.
    keys = {asset_key(value) for value in asset_types}
    by_id = {tool.get("id"): tool for tool in tools}
    wanted_build: List[tuple] = []
    if keys & SOURCE_ASSET_KEYS:
        wanted_build.append(("source_tree_audit", "the program lists source-code assets"))
    if keys & APK_ASSET_KEYS:
        wanted_build.append(("android_manifest_audit", "the program lists Android APK assets"))
    if keys & IPA_ASSET_KEYS:
        wanted_build.append(("ios_app_plist_audit", "the program lists iOS IPA assets"))
    for tool_id, why in wanted_build:
        tool = by_id.get(tool_id)
        if tool is not None:
            add(tool, [], "program", _trim("%s, and it %s" % (why, capability(tool))))

    # The target is one of the program's own store ids. That is the one case
    # where the program names the exact asset and the right tool can be named
    # back, instead of leaving a hostname scan to refuse it as out of scope.
    store_tool = STORE_ASSET_TOOLS.get(store_type)
    if store_tool:
        tool = by_id.get(store_tool)
        if tool is not None:
            add(
                tool,
                [],
                "program",
                _trim(
                    "the target is the program's own %s asset, and it %s"
                    % (store_type.lower(), capability(tool))
                ),
            )
        notes.append(
            "%s is a store id, not a file: %s needs the %s supplied before it can "
            "read anything, and nothing here downloads apps from a store."
            % (
                (store_asset or {}).get("identifier") or target,
                store_tool,
                "APK or AAB" if store_type == "GOOGLE_PLAY_APP_ID" else "IPA",
            )
        )

    if kind in CATEGORIES_FOR:
        # The tools that lead this target type, before the rest of the list, so a
        # broad instrument is not pushed out by alphabetical order.
        for tool_id in LEADING_TOOLS.get(kind, ()):
            tool = by_id.get(tool_id)
            if tool is None or tool.get("deprecated"):
                continue
            if (tool.get("category") or "").lower() not in CATEGORIES_FOR[kind]:
                continue
            if kind != "file" and needs_artefact(tool):
                continue
            add(tool, _argv_for(tool, host_of(target), target, kind), "target",
                _reason(tool, role))
        wanted = CATEGORIES_FOR[kind]
        seen_bases: set = set()
        for tool in tools:
            if len(candidates) >= limit:
                break
            if tool.get("deprecated") or _skip(tool):
                continue
            if (tool.get("category") or "").lower() not in wanted:
                continue
            # Offered only for a path that is an artefact: a tool that declares
            # it needs --bundle cannot read a host, and a plan that exits 2 is
            # not a check of the target.
            if kind != "file" and needs_artefact(tool):
                continue
            # A native binary reader takes a binary, and an APK or an IPA is a zip.
            # Offering it for the archive is an offer the tool will refuse, so it
            # is offered only for a path that is itself the binary.
            if kind == "file" and (tool.get("function_group") or "") == "binary_analysis":
                name = target.lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                if not (name.endswith(BINARY_SUFFIXES) or "." not in name):
                    continue
            base = re.split(r"[_ ]", (tool.get("id") or "").lower())[0]
            if base in seen_bases:
                continue
            if kind == "file":
                argv: Optional[List[str]] = [target]
            else:
                argv = _argv_for(tool, host_of(target), target, kind)
            if argv is None:
                continue
            seen_bases.add(base)
            add(tool, argv, "target", _reason(tool, role))
    elif kind == "unknown":
        notes.append(
            "Nothing here reads this as a target: not a URL, a host, an IP, or a path to "
            "an artefact."
        )

    # The asset types no check here covers, said plainly rather than offered as a
    # tool that cannot read them. The build tools were offered above, once.
    keys = {asset_key(value) for value in asset_types}
    if keys & STORE_ASSET_KEYS:
        notes.append(
            "This program lists app store ids. A store id is not a file, so the APK or IPA "
            "has to be supplied before a static build tool can read it."
        )
    if keys & {"hardware", "aimodel"}:
        notes.append(
            "This program lists an asset type no check here covers: it needs the physical "
            "device, or a model to send inputs to."
        )
    return {"detected_type": kind, "candidates": candidates, "notes": notes}
