# -*- coding: utf-8 -*-
"""The tool registry: data/tools.json plus the rules around it.

Every tool record carries:

    id, name, category, description, file_path, review_path, usage,
    version            - the tool's version string, reported as tool_version
    function_group     - the functional group used by the merge plan
    deprecated         - true when a canonical tool replaces this one
    replaced_by        - canonical tool id, set whenever deprecated is true
    merge_status       - "canonical" | "deprecated" | "merge_candidate"
    code_sha256        - sha256 of the script on disk, so the record proves which
                         bytes were reviewed; sealed by scripts/seal_tool_hashes.py
                         and asserted by tests/test_admission.py

Deprecated tools keep working (the file stays on disk and the id still
resolves) but they are hidden from listings and point at their replacement.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

DEFAULT_VERSION = "1.0.0"

_VERSION_RE = re.compile(
    r"^__version__\s*(?::[^=]+)?=\s*['\"]([^'\"]+)['\"]", re.MULTILINE
)


class RegistryError(Exception):
    """The registry on disk is inconsistent."""


class Registry:
    """Read-only view over data/tools.json, cached on file mtime."""

    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(data_dir)
        self.tools_json = os.path.join(self.data_dir, "tools.json")
        self.scripts_dir = os.path.join(self.data_dir, "scripts")
        self.reviews_dir = os.path.join(self.data_dir, "reviews")
        self._mtime: Optional[float] = None
        self._tools: List[Dict[str, Any]] = []
        self._by_id: Dict[str, Dict[str, Any]] = {}
        self._versions: Dict[str, str] = {}

    # -- loading ---------------------------------------------------------
    def _load(self) -> None:
        try:
            mtime = os.path.getmtime(self.tools_json)
        except OSError:
            self._tools, self._by_id, self._mtime = [], {}, None
            return
        if self._mtime == mtime:
            return
        with open(self.tools_json, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        tools = payload.get("tools", []) if isinstance(payload, dict) else payload
        if not isinstance(tools, list):
            raise RegistryError("tools.json must hold a list under the 'tools' key")
        by_id: Dict[str, Dict[str, Any]] = {}
        for tool in tools:
            tool_id = tool.get("id")
            if not tool_id:
                raise RegistryError("a tool record has no id")
            if tool_id in by_id:
                raise RegistryError("duplicate tool id: %s" % tool_id)
            by_id[tool_id] = tool
        self._tools, self._by_id, self._mtime = tools, by_id, mtime

    @property
    def tools(self) -> List[Dict[str, Any]]:
        self._load()
        return self._tools

    def reload(self) -> None:
        self._mtime = None
        self._load()

    # -- lookups ---------------------------------------------------------
    def get(self, tool_id: str) -> Optional[Dict[str, Any]]:
        self._load()
        if not isinstance(tool_id, str):
            return None
        return self._by_id.get(tool_id)

    def resolve(self, tool_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Resolve an id to the tool that should actually run.

        Returns (tool, aliased_from). A deprecated tool resolves to the tool
        named by replaced_by; aliased_from is the id the caller asked for.
        """
        tool = self.get(tool_id)
        if tool is None:
            return None, None
        seen = {tool_id}
        original = tool_id
        while tool.get("deprecated") and tool.get("replaced_by"):
            target = tool["replaced_by"]
            if target in seen:
                raise RegistryError("deprecation cycle at %s" % target)
            seen.add(target)
            nxt = self.get(target)
            if nxt is None:
                break
            tool = nxt
        return tool, (original if original != tool.get("id") else None)

    def public_tools(self, include_deprecated: bool = False) -> List[Dict[str, Any]]:
        return [
            tool
            for tool in self.tools
            if include_deprecated or not tool.get("deprecated")
        ]

    def groups(self) -> Dict[str, List[Dict[str, Any]]]:
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for tool in self.tools:
            grouped.setdefault(tool.get("function_group") or "ungrouped", []).append(tool)
        return dict(sorted(grouped.items()))

    def stats(self) -> Dict[str, Any]:
        tools = self.tools
        return {
            "tool_count": len(tools),
            "canonical_count": sum(1 for t in tools if not t.get("deprecated")),
            "deprecated_count": sum(1 for t in tools if t.get("deprecated")),
            "group_count": len(self.groups()),
        }

    # -- files -----------------------------------------------------------
    def script_path(self, tool: Dict[str, Any]) -> str:
        """Absolute path of a tool's script, refusing anything outside data/scripts."""
        relative = tool.get("file_path") or ""
        if not relative:
            raise RegistryError("tool %s has no file_path" % tool.get("id"))
        candidate = os.path.abspath(os.path.join(self.data_dir, "..", relative))
        scripts_root = os.path.abspath(self.scripts_dir)
        if os.path.commonpath([candidate, scripts_root]) != scripts_root:
            raise RegistryError("tool %s points outside data/scripts" % tool.get("id"))
        return candidate

    def review_path(self, tool: Dict[str, Any]) -> Optional[str]:
        relative = tool.get("review_path") or ""
        if not relative:
            return None
        candidate = os.path.abspath(os.path.join(self.data_dir, "..", relative))
        reviews_root = os.path.abspath(self.reviews_dir)
        if os.path.commonpath([candidate, reviews_root]) != reviews_root:
            return None
        return candidate if os.path.isfile(candidate) else None

    # -- versions --------------------------------------------------------
    def version_of(self, tool: Dict[str, Any]) -> str:
        """tool_version for the API: declared __version__, else the record, else 1.0.0."""
        tool_id = tool.get("id") or ""
        if tool_id in self._versions:
            return self._versions[tool_id]
        version = ""
        try:
            path = self.script_path(tool)
            if os.path.isfile(path):
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    head = handle.read(4000)
                match = _VERSION_RE.search(head)
                if match:
                    version = match.group(1).strip()
        except (OSError, RegistryError):
            version = ""
        if not version:
            version = str(tool.get("version") or DEFAULT_VERSION)
        self._versions[tool_id] = version
        return version


def integrity_report(registry: Registry) -> Dict[str, Any]:
    """Check the registry against the files on disk. Used by the tests."""
    tools = registry.tools
    ids = {tool.get("id") for tool in tools}
    problems: List[str] = []
    missing_script: List[str] = []
    missing_review: List[str] = []
    for tool in tools:
        tool_id = tool.get("id")
        try:
            path = registry.script_path(tool)
        except RegistryError as exc:
            problems.append(str(exc))
            continue
        if not os.path.isfile(path):
            missing_script.append(tool_id)
        if tool.get("review_path") and not registry.review_path(tool):
            missing_review.append(tool_id)
        if tool.get("deprecated"):
            if not tool.get("replaced_by"):
                problems.append("%s is deprecated with no replaced_by" % tool_id)
            elif tool["replaced_by"] not in ids:
                problems.append(
                    "%s is replaced_by unknown tool %s" % (tool_id, tool["replaced_by"])
                )
            elif tool["replaced_by"] == tool_id:
                problems.append("%s is replaced_by itself" % tool_id)
    # A leading underscore marks a shared module the tools import, not a tool:
    # _contract.py holds the output shape every tool builds its report with.
    on_disk = {
        os.path.splitext(name)[0]
        for name in os.listdir(registry.scripts_dir)
        if name.endswith(".py") and not name.startswith("_")
    }
    # An old id that points at a canonical tool has no script of its own on
    # purpose: it is an alias, and the id it names is still served.
    aliases = {
        tool["id"]
        for tool in tools
        if tool.get("replaced_by") and tool["id"] not in on_disk
    }
    return {
        "tool_count": len(tools),
        "problems": problems,
        "missing_script": sorted(missing_script),
        "missing_review": sorted(missing_review),
        "unregistered_scripts": sorted(on_disk - ids),
        "registered_without_script": sorted((ids - on_disk) - aliases),
        "alias_ids": sorted(aliases),
    }
