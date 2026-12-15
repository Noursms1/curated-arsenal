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
    if "scanner" in haystack or "bypass" in haystack or "cookie" in haystack or "http_" in haystack:
        if target_type == "url" or "/" in target:
            return [target if target.lower().startswith(("http://", "https://")) else "https://" + target]
        return ["https://" + host]
    return [host]
