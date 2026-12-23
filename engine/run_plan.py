# -*- coding: utf-8 -*-
"""The plan a run is held to: typed, hashed, and fixed before anything runs.

"We agreed in the chat" is not evidence. On 2026-12-22 a benchmark table was published
that counted a sample nothing scheduled: the dataset declared one set of denominators,
the run executed another, and no approved document named either, so a table with the
wrong denominators read as the current measurement until it was corrected in public.

A plan is the document that would have stopped it. Before a run that publishes
anything, the run states in typed steps what it will do, hashes every input it will
read and every code path it will execute, names the commit that code came from, says
what it will write and where, names the secrets it needs and never their values, and
lists the conditions it stops on. A person approves that document, and the approval
(see `engine.run_evidence`) records the hash of the document it approved.

Three properties hold this together:

* **Typed steps, no free commands.** A step is one of `STEP_FIELDS` with the fields
  that kind takes and no others. There is no step whose payload is a shell string, so
  a plan cannot carry a command by accident, and a plan carrying a field its kind does
  not take is refused by name instead of ignored.
* **The plan is immutable.** `save()` refuses to replace a plan with different
  content, and `load()` recomputes the hash and refuses a document that was edited
  after it was written.
* **The hash covers the content, never the approval.** The approval lives in its own
  record, outside the plan, so approving a plan cannot change the thing approved.

**The trap this closes early.** A plan that names the commit it is stored in is
invalid the moment it is committed: the commit changes. So the plan names
`code_commit` (the commit the code came from, which may be older than the commit that
carries the plan) and carries `code` (a hash per code path) and `fixture_set_hash`.
The guard at execution compares the code paths and the fixtures it is about to use
with those hashes, and checks that `code_commit` is an ancestor of the current HEAD.
A newer commit that only adds the plan is fine; a newer commit that changes a tool is
a different run and needs a new plan.

Where the records live: `ARSENAL_RUN_PLANS` (default `.arsenal/runs/`), which is not
committed. A plan is a record of a run, not source: the commit it names is in git, and
the approval names a person and the words they used, which is a fact about a
conversation and not about the tree.
"""
from __future__ import annotations

import ast
import datetime
import hashlib
import json
import os
import re
import subprocess
import tempfile
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional, Sequence

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PLAN_VERSION = 3
SCHEMA = "run-plan/2"
PLAN_DIR_ENV = "ARSENAL_RUN_PLANS"
DEFAULT_PLAN_DIR = os.path.join(ROOT, "docs", "runs")

# The dataset version the benchmark's fixtures belong to. It is named here so the plan
# and the script that measures share one value: two copies drift, and a drift is the
# failure this whole module exists to make visible.
BENCHMARK_DATASET = "controls-v3"

NETWORK_MODES = ("disabled", "local_only", "scoped")
SIDES = ("positive", "negative")
EXPECT = {"positive": "found", "negative": "silent"}
STOP_ACTIONS = ("stop", "refuse_write")

# The code a plan is allowed to be about. A path outside this set cannot appear in a
# plan, so a plan cannot quietly widen the thing it governs.
CODE_PATHS = (
    "scripts/benchmark.py",
    "engine/run_plan.py",
    "engine/run_evidence.py",
    "engine/controls.py",
    "engine/runner.py",
    "engine/tool_matrix.py",
    "engine/net_guard.py",
    "docs/TOOL-MATRIX.md",
)

# One step kind, because this slice has one job: re-measure the benchmark. A second
# kind is added by declaring its fields here, giving it an executor, and writing the
# two faces of its test - not by accepting whatever a caller sends.
STEP_FIELDS = {
    "measure_control": {
        # expects_connection is required, not optional: a plan that does not say which
        # samples reach the fixture server cannot tell a tool that never got there from one
        # that was never meant to go.
        "required": ("tool", "side", "expect", "input", "timeout_s", "expects_connection"),
        # expects_incomplete, when a plan sets it, says up front that this sample is
        # expected not to produce a result. It defaults to false, so a crash is an
        # incomplete sample and stops the run unless the plan said beforehand that it would.
        "optional": ("expects_incomplete",),
    },
}

STOP_CONDITIONS = (
    {"code": "plan_hash_changed", "action": "stop",
     "detail": "the plan's own hash no longer matches the approval's"},
    {"code": "code_changed", "action": "stop",
     "detail": "a code path the plan names no longer hashes to what was approved"},
    {"code": "fixture_changed", "action": "stop",
     "detail": "a fixture no longer hashes to what was approved"},
    {"code": "code_commit_not_in_history", "action": "stop",
     "detail": "the commit the code came from is not an ancestor of HEAD"},
    {"code": "network_attempted", "action": "stop",
     "detail": "a connection was attempted while the plan's network mode forbids it"},
    {"code": "write_outside_permitted", "action": "stop",
     "detail": "something was written to a path the plan does not permit"},
    {"code": "secret_value_found", "action": "refuse_write",
     "detail": "a value shaped like a credential appears in the plan or in what the run "
               "produced; the run is refused, not redacted"},
    {"code": "sample_missing", "action": "refuse_write",
     "detail": "a sample the plan names did not run, or a sample ran that the plan does "
               "not name, without an explicit state for it"},
    {"code": "request_count_drift", "action": "refuse_write",
     "detail": "the number of requests the run made is not the number the plan expected, "
               "found after the measurement completed: the run pauses for a decision"},
    {"code": "plan_copy_changed", "action": "refuse_write",
     "detail": "the plan copy the run would write beside the record is not byte-identical to "
               "the approved plan, so publishing would replace the artifact the approval is "
               "bound to"},
    {"code": "sample_no_connection", "action": "stop",
     "detail": "a sample the plan says must reach the fixture server judged no connection at "
               "all, so it did not do the work it is reported as having done"},
    {"code": "unexpected_connection", "action": "refuse_write",
     "detail": "a sample the plan says does not reach the fixture server judged a connection, "
               "so what the run reports about that sample is not what the plan authorised"},
    {"code": "fixture_files_left", "action": "refuse_write",
     "detail": "the fixture files the run wrote outside the tree were not all removed, or the "
               "run cannot say which were: a run that leaves files behind says so in its record "
               "rather than cleaning up quietly"},
    {"code": "request_count_stop", "action": "stop",
     "detail": "the executor stopped the run because the request count had already gone "
               "past what the plan expected, so the samples did not complete and a decision "
               "cannot complete them afterwards"},
    {"code": "approval_used", "action": "stop",
     "detail": "the approval was spent when a measurement started, so a second measurement "
               "against it is a second decision"},
    {"code": "approval_released", "action": "stop",
     "detail": "the claim the run held was given back, so this approval cannot publish: a "
               "release is an audited act and the approval stays spent"},
    {"code": "mandate_edited", "action": "stop",
     "detail": "the mandate does not hash to its own approval, plan, claim and attempt"},
    {"code": "attempt_unrecorded", "action": "stop",
     "detail": "no attempt is recorded against this approval, so the mandate names a "
               "measurement the ledger never saw"},
    {"code": "run_in_progress", "action": "stop",
     "detail": "another measurement holds this directory, and two at once produce failures "
               "that belong to neither"},
    {"code": "sample_incomplete", "action": "stop",
     "detail": "a sample crashed, timed out or produced no report, so it measured nothing: "
               "an incomplete sample is not a negative and not a confirmed zero, and no "
               "decision completes it after the run"},
    {"code": "instrument_changed", "action": "stop",
     "detail": "a tool's script, the registry, a local dependency or the manifest beside the "
               "plan no longer hashes to what the plan bound, or the manifest is missing, or a "
               "tool the plan measures with is not in it: the subject of the measurement is not "
               "the one that was approved"},
    {"code": "environment_changed", "action": "stop",
     "detail": "the interpreter, the platform or a package build is not the one the plan names, "
               "so the same code and the same fixtures would produce a different number"},
)

# Conditions on the release of a claim. Not stop conditions: nothing is running when one is
# evaluated, so a row here refuses the release act and leaves the claim, the lock and the
# attempt exactly as they were. Keeping them in the same list would weaken the meaning of a
# stop condition, which is a row that stops an attempt, a measurement or a publication.
RELEASE_CONDITIONS = (
    {"code": "release_without_actor_or_reason", "action": "refuse_release",
     "detail": "a release is recorded with the verified operator's identity and a reason, or "
               "it does not happen: the actor comes from the operator identity the run is "
               "under, not from an argument anyone can write"},
)

# A value shaped like a credential, never a name. The plan has no field for a value, so
# this is a second fence: it catches a value pasted into a field that takes words.
SECRET_PREFIXES = ("ghp_", "github_pat_", "sk-", "AKIA", "xoxb-", "xoxp-",
                   "-----BEGIN", "eyJhbGciOi")
SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


class PlanError(ValueError):
    """A plan that does not describe a run that may happen."""

    def __init__(self, code: str, detail: str):
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------
# Hashing: one canonical form, so two runs of this code agree byte for byte
# --------------------------------------------------------------------------
def canonical(document: Any) -> str:
    """The document as one string, by rules a reader can reimplement.

    The hash is a contract, so the encoding is fixed rather than left to whatever
    `json.dumps` happens to do:

    * keys are sorted by Unicode code point, at every depth;
    * no whitespace between tokens (`separators=(",", ":")`);
    * strings are written as UTF-8 characters, not backslash-u escapes (`ensure_ascii=False`),
      so the same text has one encoding rather than two;
    * only integers are numbers. A float is refused, because `0.1` and `1e-1` are the
      same value with two spellings and a hash cannot survive two spellings;
    * `true`, `false` and `null` are the only literals;
    * duplicate keys are refused when a plan is read, because a document with two
      answers for one key has no canonical form at all.
    """
    _check_canonical(document)
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _check_canonical(node: Any, where: str = "the plan") -> None:
    if isinstance(node, float):
        raise PlanError("canonical_number",
                        "%s holds the float %r. A plan carries integers: two spellings of one "
                        "value cannot share a hash" % (where, node))
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str):
                raise PlanError("canonical_key", "%s has a %s key; keys are strings"
                                % (where, type(key).__name__))
            _check_canonical(value, "%s.%s" % (where, key))
    elif isinstance(node, (list, tuple)):
        for index, item in enumerate(node):
            _check_canonical(item, "%s[%d]" % (where, index))
    elif isinstance(node, (str, int, bool)) or node is None:
        return
    else:
        raise PlanError("canonical_type", "%s holds a %s, which has no canonical form here"
                        % (where, type(node).__name__))


def _no_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise PlanError("duplicate_key",
                            "the document carries %r twice, so it has two answers for one key "
                            "and no canonical form" % (key,))
        seen[key] = value
    return seen


def plan_hash(document: Dict[str, Any]) -> str:
    """The hash of the plan's content, with the hash field itself removed.

    Removing it is what makes the hash checkable at all: a hash computed over itself
    is a hash nobody can recompute.
    """
    body = {key: value for key, value in document.items() if key != "plan_sha256"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def seal(document: Dict[str, Any]) -> Dict[str, Any]:
    """The document with its hash filled in. A copy: the caller's dict is untouched."""
    sealed = dict(document)
    sealed["plan_sha256"] = plan_hash(document)
    return sealed


def fixture_set_hash(steps: Sequence[Dict[str, Any]]) -> str:
    """One hash over every fixture the run will be pointed at, in step order.

    The plan names this beside the code commit because it is the other half of what
    was approved: a commit pins the code, and this pins the data the code is run
    against, including fixtures that are copied into a sandbox before a tool reads
    them.
    """
    identities = [{"tool": step.get("tool"), "side": step.get("side"),
                   "input": step.get("input")} for step in steps]
    return hashlib.sha256(canonical(identities).encode("utf-8")).hexdigest()


# The packages whose version can move a measurement while the code stands still.
MEASURED_PACKAGES = ("flask", "requests", "urllib3", "certifi", "dnspython",
                     "beautifulsoup4", "pefile", "pyjwt", "yara-python", "oletools",
                     "python-dotenv", "zxcvbn", "cryptography", "eth-utils", "boto3",
                     "botocore", "azure-storage-blob", "azure-core", "markdown")


def environment() -> Dict[str, Any]:
    """What the measurement runs in, as facts the guard can compare later.

    A fixed commit and fixed fixtures still produce a different number on a different
    interpreter, a different platform or a different build of a library. This is the part
    of the run that is not in git, so the plan carries it and the guard refuses a run
    whose environment is not the approved one.
    """
    import importlib.metadata
    import platform as platform_module

    packages = {}
    for name in MEASURED_PACKAGES:
        try:
            packages[name] = importlib.metadata.version(name)
        except Exception:  # noqa: BLE001 - an absent package is a fact, not an error
            packages[name] = "absent"
    return {
        "python": platform_module.python_version(),
        "implementation": platform_module.python_implementation(),
        "platform": platform_module.platform(),
        "packages": packages,
    }


def tree_snapshot(root: Optional[str] = None) -> Dict[str, str]:
    """The tracked files of this tree, by hash. What a run may change is a diff.

    A comparison after the work cannot know what was written unless something recorded the
    tree before it: this is that record, and it is why a write outside the permitted paths
    can be named rather than assumed absent.
    """
    base = os.path.abspath(root or ROOT)
    listing = _git(base, "ls-files", "-z")
    snapshot = {}
    for rel in listing.split("\0"):
        if not rel:
            continue
        path = os.path.join(base, rel)
        if os.path.isfile(path):
            snapshot[rel] = file_hash(path)
    return snapshot


def snapshot_diff(before: Dict[str, str], after: Dict[str, str],
                  permitted: Sequence[str] = ()) -> List[Dict[str, str]]:
    """Every tracked file that changed, appeared or disappeared outside the permitted paths."""
    allowed = set(permitted)
    # A permitted entry that ends in a slash permits the directory: the ledger of attempts is
    # one file per attempt and the plan names the directory rather than a file it cannot know
    # the name of yet. Everything else is an exact path.
    prefixes = tuple(entry for entry in allowed if str(entry).endswith("/"))
    changed = []
    for rel in sorted(set(before) | set(after)):
        if rel in allowed or (prefixes and str(rel).startswith(prefixes)):
            continue
        if before.get(rel) != after.get(rel):
            changed.append({"path": rel, "before": before.get(rel), "after": after.get(rel)})
    return changed


# The generation time, beside the plan and outside the hash. Named once, here.
GENERATED_NAME = "generated.json"

# The manifest of the measured subject, beside the plan and bound by one hash in the plan.
# A plan that names only the instrument it measures with leaves the thing measured free to
# change: a tool's bytes are not in `code`, and the registry is not either. The manifest is
# what a reader opens when the guard refuses, because one hash cannot say which tool moved.
INSTRUMENT_NAME = "instrument.json"
INSTRUMENT_KIND = "instrument"

PLAN_PLACEHOLDER = "<plan>"
RUN_PLACEHOLDER = "<run>"


def permitted_paths(plan: Dict[str, Any], run_id: Optional[str] = None) -> List[str]:
    """The paths a plan permits, with `<plan>` and `<run>` resolved.

    A plan that names `docs/runs/<plan>/actual-<run>.json` names a path that contains the
    hash of the document naming it and the id of a run that does not exist yet. Both are
    resolved from facts the plan itself carries or the run has just made: the hash from the
    plan, the run id from the run. The permission and the paths the run writes are then the
    same strings, which is what makes the declared list checkable.
    """
    digest = str(plan.get("plan_sha256") or plan_hash(plan))
    resolved = [str(entry.get("path")).replace(PLAN_PLACEHOLDER, digest)
                for entry in plan.get("writes") or []]
    if run_id:
        resolved = [path.replace(RUN_PLACEHOLDER, str(run_id)) for path in resolved]
    return resolved


def file_hash(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


# --------------------------------------------------------------------------
# The instrument: the subject of the measurement, bound by one hash
# --------------------------------------------------------------------------
# The plan's `code` list names the measuring instrument - the planner, the guard, the
# runner, the controls, the matrix. The subject is the other half: every tool script the
# registry lists, the registry itself, and the local modules and data files those scripts
# reach. A run whose instrument is bound and whose subject is not can measure a tool nobody
# approved, so the subject gets its own hash, its own manifest and its own stop condition.

LOCAL_MODULE_DIRS = ("engine", "scripts", "data/scripts")

# A string literal that names an existing file is treated as a dependency. The suffixes keep
# prose out of the manifest; the existence check keeps a path that does not resolve out of it.
DATA_SUFFIXES = (".list", ".txt", ".json", ".md", ".yml", ".yaml", ".pem", ".rules", ".dat")


def _module_index(root: str) -> Dict[str, str]:
    """Local module name -> tree path, for the folders a tool may import from."""
    index: Dict[str, str] = {}
    for folder in LOCAL_MODULE_DIRS:
        directory = os.path.join(root, folder)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.endswith(".py"):
                index.setdefault(name[:-3], folder + "/" + name)
    return index


def _module_reach(path: str):
    """The top-level module names a file imports, and the literals that could name a file."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            tree = ast.parse(handle.read())
    except (OSError, SyntaxError):
        return [], []
    names: List[str] = []
    literals: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module and not node.level:
                names.append(node.module.split(".")[0])
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
            if text.endswith(DATA_SUFFIXES) or "/" in text:
                literals.append(text)
    return names, literals


def local_dependencies(root: Optional[str], bound_paths: Iterable[str]) -> List[Dict[str, str]]:
    """Every local module and data file the tool scripts reach, by path and hash.

    Static, and that is the limit the manifest states beside the result: an import is read
    from the syntax tree and a path from a string literal that resolves to a file. A path
    assembled at run time from parts is not found here, so the method is part of the record
    rather than an assumption a reader has to make.
    """
    base = os.path.abspath(root or ROOT)
    modules = _module_index(base)
    seen = set(bound_paths)
    queue = [path for path in seen if str(path).endswith(".py")]
    found: Dict[str, str] = {}
    while queue:
        relative = queue.pop(0)
        names, literals = _module_reach(os.path.join(base, relative))
        for name in names:
            target = modules.get(name)
            if target and target not in seen:
                seen.add(target)
                found[target] = file_hash(os.path.join(base, target))
                queue.append(target)
        for text in literals:
            if os.path.isabs(text) or ".." in text.split("/"):
                continue
            for option in (text, "data/" + text, "data/wordlists/" + text):
                full = os.path.join(base, option)
                if os.path.isfile(full) and option not in seen:
                    seen.add(option)
                    found[option] = file_hash(full)
                    break
    return [{"path": path, "sha256": found[path]} for path in sorted(found)]


def instrument_manifest(root: Optional[str] = None) -> Dict[str, Any]:
    """What the run measures with: every registered tool, the registry, what they reach.

    `code_sha256` is the sha256 of the script's bytes now, never the value the registry
    records: a registry that was re-sealed after an edit would otherwise vouch for the edit.
    The registry's own bytes are bound separately by `registry_sha256`, so a change to a
    tool's config, argv or path shows even when the script did not move.
    """
    from engine.registry import Registry

    base = os.path.abspath(root or ROOT)
    registry = Registry(os.path.join(base, "data"))
    entries = []
    for tool in registry.tools:
        script = registry.script_path(tool)
        entries.append({"id": str(tool.get("id")),
                        "path": os.path.relpath(script, base).replace(os.sep, "/"),
                        "code_sha256": file_hash(script)})
    entries.sort(key=lambda entry: entry["id"])
    return {
        "kind": INSTRUMENT_KIND,
        "how": "code_sha256 is the sha256 of each script's bytes when the manifest was built, "
               "not the value recorded in the registry. dependencies are the local modules the "
               "scripts import and the files their string literals name, found statically; a "
               "path assembled at run time from parts is not found this way",
        "registry_sha256": file_hash(os.path.join(base, "data", "tools.json")),
        "entries": entries,
        "dependencies": local_dependencies(base, {entry["path"] for entry in entries}),
    }


def instrument_hash(manifest: Dict[str, Any]) -> str:
    """One hash over the manifest, in the same canonical form as everything else here."""
    return hashlib.sha256(canonical(manifest).encode("utf-8")).hexdigest()


def instrument_problems(manifest: Any) -> List[Dict[str, str]]:
    """Everything wrong with a manifest, each with a code. Its shape is part of its hash."""
    found: List[Dict[str, str]] = []

    def bad(code: str, detail: str) -> None:
        found.append({"code": code, "detail": detail})

    if not isinstance(manifest, dict):
        bad("instrument_not_a_manifest", "a manifest is a JSON object, not %s"
            % type(manifest).__name__)
        return found
    if manifest.get("kind") != INSTRUMENT_KIND:
        bad("instrument_kind", "the manifest says kind %r and this code reads %r"
            % (manifest.get("kind"), INSTRUMENT_KIND))
    if not re.match(r"^[0-9a-f]{64}$", str(manifest.get("registry_sha256") or "")):
        bad("instrument_registry_hash",
            "the manifest carries no sha256 of data/tools.json, so a change to a tool's config "
            "or path would not be bound")
    entries = manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        bad("instrument_entries", "a manifest with no entry binds no tool")
        entries = []
    ids: List[str] = []
    paths: Dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            bad("instrument_entry", "an entry is %s, not an object" % type(entry).__name__)
            continue
        tool_id = str(entry.get("id") or "")
        path = str(entry.get("path") or "")
        digest = str(entry.get("code_sha256") or "")
        if not tool_id:
            bad("instrument_entry", "an entry carries no id")
        if not path or os.path.isabs(path) or ".." in path.split("/"):
            bad("instrument_path", "%r is not a path inside this tree" % (path,))
        if not re.match(r"^[0-9a-f]{64}$", digest):
            bad("instrument_hash", "%s carries no sha256" % (tool_id or path,))
        if tool_id in ids:
            bad("instrument_duplicate_id",
                "%s appears twice, so one manifest carries two answers for one tool" % tool_id)
        ids.append(tool_id)
        # One script may serve two ids - 175 records name 172 scripts. That is allowed while
        # the bytes are one file. The same path under two hashes is two claims about one
        # file, and one of them is wrong.
        if path in paths and paths[path] != digest:
            bad("instrument_path_conflict",
                "%s is bound to %s and to %s" % (path, paths[path][:12], digest[:12]))
        paths[path] = digest
    if ids != sorted(ids):
        bad("instrument_order",
            "entries are sorted by id, so one set of tools has one canonical form and one hash")
    dependencies = manifest.get("dependencies")
    if not isinstance(dependencies, list):
        bad("instrument_dependencies",
            "the manifest carries no dependencies list, so a shared module or a wordlist a "
            "script reads is not bound by anything")
        dependencies = []
    seen_paths: Dict[str, str] = {}
    order = []
    for entry in dependencies:
        if not isinstance(entry, dict):
            bad("instrument_dependency", "a dependency is %s, not an object"
                % type(entry).__name__)
            continue
        path = str(entry.get("path") or "")
        digest = str(entry.get("sha256") or "")
        if not path or os.path.isabs(path) or ".." in path.split("/"):
            bad("instrument_dependency_path", "%r is not a path inside this tree" % (path,))
        if not re.match(r"^[0-9a-f]{64}$", digest):
            bad("instrument_dependency_hash", "%s carries no sha256" % (path,))
        if path in seen_paths and seen_paths[path] != digest:
            bad("instrument_dependency_conflict",
                "%s is bound to %s and to %s" % (path, seen_paths[path][:12], digest[:12]))
        seen_paths[path] = digest
        order.append(path)
    if order != sorted(order):
        bad("instrument_dependency_order", "dependencies are sorted by path, for the same reason")
    return found


def ensure_instrument(plan: Dict[str, Any], directory: Optional[str] = None,
                      root: Optional[str] = None) -> str:
    """Write the manifest beside the plan, or refuse. One manifest per plan, never replaced."""
    base = os.path.abspath(root or ROOT)
    digest = str(plan.get("plan_sha256") or plan_hash(plan))
    expected = str(plan.get("instrument_sha256") or "")
    manifest = instrument_manifest(base)
    found = instrument_problems(manifest)
    if found:
        raise PlanError(found[0]["code"], "; ".join(item["detail"] for item in found))
    actual = instrument_hash(manifest)
    if expected and actual != expected:
        raise PlanError("instrument_stale",
                        "the plan binds the instrument as %s and this tree's tools, registry and "
                        "dependencies hash to %s: something the plan measures with changed after "
                        "it was planned" % (expected[:12], actual[:12]))
    target = os.path.join(directory_for(digest, directory, base), INSTRUMENT_NAME)
    if os.path.isfile(target):
        with open(target, encoding="utf-8") as handle:
            existing = json.load(handle, object_pairs_hook=_no_duplicate_keys)
        if instrument_hash(existing) != expected:
            raise PlanError("instrument_not_immutable",
                            "%s already holds a manifest that hashes to %s and this plan binds %s"
                            % (target, instrument_hash(existing)[:12], expected[:12]))
        return target
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return target


# --------------------------------------------------------------------------
# Building the one plan this slice knows: the benchmark re-measurement
# --------------------------------------------------------------------------
def _git(root: str, *args: str) -> str:
    result = subprocess.run(["git", "-C", root] + list(args), capture_output=True,
                            text=True)
    return (result.stdout or "").strip()


def code_commit(root: str = ROOT) -> str:
    sha = _git(root, "rev-parse", "HEAD")
    if not sha:
        raise PlanError("no_commit", "there is no commit to name: a plan is about a "
                                     "commit, and this tree has none")
    return sha


def tree_dirty(root: str = ROOT) -> bool:
    return bool(_git(root, "status", "--porcelain"))


def is_ancestor(root: str, sha: str) -> bool:
    """Whether the commit is in this branch's history. Exit 0 is yes, 1 is no."""
    result = subprocess.run(["git", "-C", root, "merge-base", "--is-ancestor", sha, "HEAD"],
                            capture_output=True, text=True)
    return result.returncode == 0


def _fixture_hosts(steps: Sequence[Dict[str, Any]]) -> List[str]:
    """The hosts this plan's fixtures reach, read from the URLs the run will use.

    Computed from the same `controls.url_for` the run calls, so the plan declares where its
    own samples go rather than where someone believed they go. A sample whose input is a
    file reaches no host and contributes none.
    """
    from . import controls

    hosts = set()
    for step in steps:
        if "served" not in (step.get("input") or {}):
            continue
        url = controls.url_for(str(step.get("tool") or ""))
        if not url:
            continue
        host = urllib.parse.urlsplit(url).hostname
        if host:
            hosts.add(host)
    return sorted(hosts)


def _input_for(root: str, tool: str, spec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The identity of what a tool is pointed at: a served path, or a file and its hash.

    A served fixture has no bytes to hash and a port chosen per run, so its identity is
    the path the control server answers, which is the reviewed part.
    """
    if "fixture_path" in spec:
        path = os.path.join(root, spec["fixture_path"])
        if not os.path.isfile(path):
            raise PlanError("fixture_missing",
                            "%s declares the fixture %s and the file is not there, so the "
                            "plan cannot hash what the run would read"
                            % (tool, spec["fixture_path"]))
        return {"path": spec["fixture_path"], "sha256": file_hash(path)}
    if "path" in spec:
        return {"served": spec["path"]}
    if "fixture" in spec:
        # A fixture that is the value itself: the runner writes it into a temp file, with
        # `fixture_suffix` when the tool only reads a path. Its identity is the content the
        # run writes, so a change to that string is a change to what was approved, and the
        # suffix is part of it because it decides what the tool is handed.
        content = spec["fixture"]
        if not isinstance(content, str):
            return None
        return {"inline": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                "suffix": spec.get("fixture_suffix") or ""}
    return None


def _code_hashes(root: str) -> List[Dict[str, str]]:
    hashes = []
    for rel in CODE_PATHS:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            raise PlanError("code_path_missing",
                            "the plan names %s as a code path and it is not in this tree"
                            % rel)
        hashes.append({"path": rel, "sha256": file_hash(path)})
    return hashes


def build_benchmark_plan(root: Optional[str] = None, timeout: int = 45,
                         now: Optional[str] = None,
                         matrix_path: Optional[str] = None) -> Dict[str, Any]:
    """The plan for one benchmark re-measurement, built from the repository itself.

    Nothing here is typed by hand. The steps come from `engine/controls.py`, the
    schedule comes from `docs/TOOL-MATRIX.md`, the code hashes come from the files, and
    the denominators are counted from the steps. A fixture that no row schedules cannot
    reach this plan: it raises instead, which is the defect that produced the wrong
    table in the first place.
    """
    from engine import controls, tool_matrix

    base = os.path.abspath(root or ROOT)
    if tree_dirty(base):
        raise PlanError("tree_dirty",
                        "the tree has uncommitted changes, so no commit describes the code "
                        "that would run: commit or stash first, then plan")
    scheduled = tool_matrix.rows(matrix_path or os.path.join(base, "docs", "TOOL-MATRIX.md"))
    unscheduled = sorted(tool for tool in controls.CONTROLS if tool not in scheduled)
    if unscheduled:
        raise PlanError(
            "fixture_unscheduled",
            "these controls have a fixture and no row in docs/TOOL-MATRIX.md, so a run that "
            "iterates the matrix would never execute them: %s. Add the row, or remove the "
            "fixture and bump the dataset - but do not measure around it."
            % ", ".join(unscheduled))

    steps: List[Dict[str, Any]] = []
    for tool in sorted(scheduled):
        spec = controls.CONTROLS.get(tool)
        if not spec:
            continue
        positive = _input_for(base, tool, spec)
        if positive is None:
            # A tool with no fixture is not a sample. A tool whose fixture the builder
            # could not express is a sample that would vanish from the plan and still run,
            # which is the defect that produced the wrong table: it refuses instead, with
            # the same force as a fixture no row schedules.
            declared = [key for key in ("fixture", "fixture_path", "path") if key in spec]
            if declared:
                raise PlanError(
                    "fixture_not_expressible",
                    "%s declares a fixture (%s) that this plan cannot express as a sample, so "
                    "a run built from this plan would measure it and not account for it. Fix "
                    "the builder - do not measure around it."
                    % (tool, ", ".join(declared)))
            continue  # a tool with no fixture is not a sample, and the plan says so below
        steps.append({"kind": "measure_control", "tool": tool, "side": "positive",
                      "expect": EXPECT["positive"], "input": positive, "timeout_s": timeout,
                      "expects_connection": "served" in positive})
        # A twin is a path on the control server, a second fixture, or a whole host with
        # nothing on it. All three are samples the run measures, so all three are steps:
        # a sample the plan cannot name is a sample that runs unaccounted for.
        twins = controls.NEGATIVE_TWINS.get(tool) or ()
        if isinstance(twins, (str, dict)):
            twins = (twins,)
        for twin in twins:
            if isinstance(twin, dict):
                identity = _input_for(base, tool, twin)
                if identity is None:
                    raise PlanError(
                        "fixture_not_expressible",
                        "%s declares a negative fixture that this plan cannot express as a "
                        "sample, so a run built from this plan would measure it and not "
                        "account for it" % tool)
                served = False
            else:
                identity = {"served": twin}
                served = True
            steps.append({"kind": "measure_control", "tool": tool, "side": "negative",
                          "expect": EXPECT["negative"], "input": identity,
                          "timeout_s": timeout, "expects_connection": served})
        clean = controls.NEGATIVE_HOSTS.get(tool)
        if clean:
            # The clean host answers nothing, so the sample is a served path on a second
            # server the run starts: it reaches that server, and it is still local.
            steps.append({"kind": "measure_control", "tool": tool, "side": "negative",
                          "expect": EXPECT["negative"], "input": {"served": clean},
                          "timeout_s": timeout, "expects_connection": True})

    positives = sum(1 for step in steps if step["side"] == "positive")
    negatives = sum(1 for step in steps if step["side"] == "negative")
    document = {
        "plan_version": PLAN_VERSION,
        "schema": SCHEMA,
        "kind": "benchmark",
        # No created_at. The hash covers the document's content, so a timestamp inside it made
        # the hash change when nothing else did, and a hash that is not reproducible from the
        # content is not a hash anyone can approve. The generation time is recorded beside the
        # plan (generated.json) and is not covered - which the docs say in those words.
        "code_commit": code_commit(base),
        "dataset": BENCHMARK_DATASET,
        "code": _code_hashes(base),
        # The subject, in one hash, beside the instrument's eight paths: the tools a run
        # measures are not the instrument that measures them, and a plan that binds only the
        # second leaves the first free to change.
        "instrument_sha256": instrument_hash(instrument_manifest(base)),
        "environment": environment(),
        "fixture_set_hash": fixture_set_hash(steps),
        "steps": steps,
        "denominators": {"positives": positives, "negatives": negatives,
                         "samples": positives + negatives},
        "network": {"mode": "local_only", "scope": ["127.0.0.1"],
                    "expected_requests": positives + negatives,
                    "request_unit": "tool_invocation",
                    # The hosts this plan declares its own fixtures reach, taken from the URLs
                    # the run will actually use. A refusal can then say which of two things
                    # happened: the plan's declared target turned out not to be in the plan's
                    # scope (the plan disagrees with itself, and a person settles it), or
                    # something tried to reach a host the plan never named (the attempt
                    # happened, and no later decision makes it authorised). Without this list
                    # the two are one fact, and the wrong one pauses a run that should stop.
                    "expected_hosts": _fixture_hosts(steps),
                    # A floor, not an exact count: every served sample must reach the fixture
                    # server at least once, so a run that did its work cannot judge fewer
                    # connections than served samples. More is legitimate - a retry, a tool
                    # that makes several requests - so above the floor is recorded and
                    # compared across runs rather than refused. An exact pin needs a measured
                    # run to fix it, and inventing one today would be a number nobody measured.
                    "expected_connections": sum(1 for step in steps
                                                if "served" in (step.get("input") or {})),
                    "connections_rule": "floor: one judged connection per served sample"},
        # Only what the run itself writes. The approval is an input to the run, recorded by
        # the person who gave it before the run starts, so it is published beside the record
        # but it is not one of the run's writes: a permitted list that includes an input
        # would authorise the run to write a decision it never made.
        # What is written at each stage, because "the run's writes" is not the whole story:
        # the plan is written when it is made and copied again when the run publishes, the
        # approval is written by the person who approves, and only the rest is the run's.
        "stage_writes": {
            "plan generation": ["docs/runs/<plan>/plan.json",
                                "docs/runs/<plan>/instrument.json"],
            "approval": ["docs/runs/<plan>/approval.json"],
            "run": ["docs/BENCHMARK.md", "docs/runs/<plan>/plan.json",
                    "docs/runs/<plan>/actual-<run>.json",
                    "docs/runs/<plan>/receipt-<run>.json",
                    "docs/runs/<plan>/attempts/"],
            "note": "plan.json is written twice: once by the plan generator and again by the "
                    "publishing run, which copies the plan it ran under beside the record",
        },
        "writes": [{"path": "docs/BENCHMARK.md", "kind": "report"},
                   {"path": "docs/runs/<plan>/plan.json", "kind": "plan"},
                   {"path": "docs/runs/<plan>/instrument.json", "kind": "instrument"},
                   {"path": "docs/runs/<plan>/actual-<run>.json", "kind": "execution record"},
                   {"path": "docs/runs/<plan>/receipt-<run>.json", "kind": "receipt"},
                   # A directory, because the file names carry attempt ids the plan cannot know
                   # yet. A trailing slash permits everything under it and nothing else.
                   {"path": "docs/runs/<plan>/attempts/", "kind": "attempts"}],
        # Where the ledger of attempts lives, said by the plan so the evidence of an abort is
        # not left to a directory something else may clean up. One file per attempt: its id,
        # its start, its end, its state and the reason it ended, published or not.
        "attempts": {"path": "docs/runs/<plan>/attempts/",
                     "per_attempt": "attempt-<attempt>.json",
                     "carries": "id, plan, approval, start, end, state (measuring, published, "
                                "refused, blocked, cancelled), the reason it ended, and every "
                                "publication failure, published or not",
                     "written_by": "authorise() at the transition from approved to measuring, "
                                   "and the step that ends the attempt"},
        "temp_files": {
            "kind": "fixture files the run writes outside the tree, for a tool to read",
            "path": tempfile.gettempdir(),
            "inline": sum(1 for step in steps if "inline" in (step.get("input") or {})),
            "copied": sum(1 for step in steps if "path" in (step.get("input") or {})),
            "count": sum(1 for step in steps
                         if "inline" in (step.get("input") or {})
                         or "path" in (step.get("input") or {})),
            "deleted": True,
            "deleted_by": "the run, after the measurement and before it publishes",
            "recorded": "the execution record's temp_files carries what was written, what was "
                        "removed and what would not go; files left behind are fixture_files_left "
                        "and refuse the write",
        },
        "secrets": [],
        "stop_conditions": [dict(condition) for condition in STOP_CONDITIONS],
        "release_conditions": [dict(condition) for condition in RELEASE_CONDITIONS],
        # The plan declares how many rows each guard list carries, and the loader compares the
        # declaration with the rows. A second release condition is then a change to this
        # declaration - visible in the diff, and covered by a new approval - rather than a
        # number the code remembers and refuses.
        "guard_row_counts": {"stop_conditions": len(STOP_CONDITIONS),
                             "release_conditions": len(RELEASE_CONDITIONS)},
    }
    validate(document, root=base)
    return seal(document)


# --------------------------------------------------------------------------
# Validation: every refusal names the field and says what to do instead
# --------------------------------------------------------------------------
def _value_shaped(text: str) -> bool:
    return any(prefix in text for prefix in SECRET_PREFIXES)


def _strings(node: Any) -> Iterable[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            for found in _strings(value):
                yield found
    elif isinstance(node, (list, tuple)):
        for item in node:
            for found in _strings(item):
                yield found


def problems(document: Dict[str, Any], root: Optional[str] = None) -> List[Dict[str, str]]:
    """Everything wrong with this plan, each with a code and a way to fix it."""
    base = os.path.abspath(root or ROOT)
    found: List[Dict[str, str]] = []

    def bad(code: str, detail: str) -> None:
        found.append({"code": code, "detail": detail})

    if not isinstance(document, dict):
        bad("plan_not_a_document", "a plan is a JSON object, not %s" % type(document).__name__)
        return found
    if document.get("plan_version") != PLAN_VERSION:
        bad("plan_version", "the plan says version %r and this code reads version %d"
            % (document.get("plan_version"), PLAN_VERSION))
    if document.get("schema") != SCHEMA:
        bad("schema", "the plan's schema is %r and this code reads %r; the hash rules are part "
                      "of the schema, so a plan is only recomputable against the one it was "
                      "written for" % (document.get("schema"), SCHEMA))
    env = document.get("environment")
    if not isinstance(env, dict) or not env:
        bad("environment", "the plan does not name the environment it measures in, and an "
                           "interpreter, a platform or a library build can move a measurement "
                           "while the code stands still")
    else:
        for key in ("python", "implementation", "platform", "packages"):
            if key not in env:
                bad("environment", "environment.%s is missing" % key)
    if document.get("kind") != "benchmark":
        bad("unknown_kind", "this build knows one kind, `benchmark`, and the plan says %r. A "
                            "kind is added by declaring its step fields and its executor, not "
                            "by naming it here" % (document.get("kind"),))
        return found
    commit = str(document.get("code_commit") or "")
    if not re.match(r"^[0-9a-f]{40}$", commit):
        bad("code_commit", "code_commit must be a full commit id; it is %r" % (commit,))
    if document.get("dataset") != BENCHMARK_DATASET:
        bad("dataset", "the plan measures dataset %r and this code measures %r"
            % (document.get("dataset"), BENCHMARK_DATASET))

    code = document.get("code")
    if not isinstance(code, list) or not code:
        bad("code_paths", "the plan names no code paths, so the guard has nothing to compare "
                          "at execution")
    else:
        for entry in code:
            path = str((entry or {}).get("path") or "")
            if path not in CODE_PATHS:
                bad("code_path", "%r is not a path this plan may be about; the set is in "
                                 "engine/run_plan.py CODE_PATHS" % (path,))
            elif not re.match(r"^[0-9a-f]{64}$", str((entry or {}).get("sha256") or "")):
                bad("code_hash", "%s carries no sha256" % (path,))

    instrument = str(document.get("instrument_sha256") or "")
    if not instrument:
        bad("instrument_missing",
            "the plan carries no instrument_sha256, so it binds the instrument it measures with "
            "and not the subject it measures: a tool's own bytes could change and nothing the "
            "plan names would notice. This is not the same fact as plan_hash_stale: the hash "
            "here describes the plan, and a plan can be perfectly sealed while binding no "
            "subject at all")
    elif not re.match(r"^[0-9a-f]{64}$", instrument):
        bad("instrument_hash", "instrument_sha256 is %r, which is not a sha256" % (instrument,))

    steps = document.get("steps")
    if not isinstance(steps, list) or not steps:
        bad("steps", "a plan with no steps describes no run")
        steps = []
    seen = set()
    positives = negatives = 0
    for index, step in enumerate(steps):
        where = "step %d" % index
        if not isinstance(step, dict):
            bad("step_not_an_object", "%s is %s" % (where, type(step).__name__))
            continue
        kind = step.get("kind")
        if kind not in STEP_FIELDS:
            bad("unknown_step_kind",
                "%s has kind %r. There is no step whose payload is a free command: a kind is "
                "added by declaring its fields and its executor" % (where, kind))
            continue
        allowed = set(STEP_FIELDS[kind]["required"]) | set(STEP_FIELDS[kind]["optional"]) | {"kind"}
        extra = sorted(set(step) - allowed)
        if extra:
            bad("unknown_field", "%s of kind %s carries %s, which that kind does not take"
                % (where, kind, ", ".join(extra)))
        missing = [name for name in STEP_FIELDS[kind]["required"] if name not in step]
        if missing:
            bad("missing_field", "%s of kind %s is missing %s"
                % (where, kind, ", ".join(missing)))
            continue
        side = step.get("side")
        if side not in SIDES:
            bad("side", "%s says side %r; it is %s" % (where, side, " or ".join(SIDES)))
            continue
        if step.get("expect") != EXPECT[side]:
            bad("expect", "%s is a %s step and expects %r; a %s fixture is built to be %s"
                % (where, side, step.get("expect"), side, EXPECT[side]))
        timeout = step.get("timeout_s")
        if not isinstance(timeout, int) or timeout <= 0:
            bad("timeout", "%s carries timeout_s %r" % (where, timeout))
        if not isinstance(step.get("expects_connection"), bool):
            bad("expects_connection",
                "%s does not say whether its sample is expected to open a connection, so a "
                "sample that never reached the fixture server cannot be told from one that "
                "was not supposed to" % where)
        if "expects_incomplete" in step and not isinstance(step.get("expects_incomplete"), bool):
            bad("expects_incomplete",
                "%s carries expects_incomplete %r, which is not a yes or a no: a sample is "
                "expected to produce a result unless the plan says beforehand that it is not"
                % (where, step.get("expects_incomplete")))
        identity = step.get("input") or {}
        if not isinstance(identity, dict) or not ({"served"} & set(identity) or
                                                  {"path", "sha256"} <= set(identity) or
                                                  {"inline"} & set(identity)):
            bad("input", "%s names an input that is neither a served path, a file with a "
                         "sha256, nor inline content with one" % where)
        else:
            if "sha256" in identity and not re.match(r"^[0-9a-f]{64}$", str(identity["sha256"])):
                bad("input_hash", "%s carries a malformed sha256" % where)
            if "inline" in identity and not re.match(r"^[0-9a-f]{64}$", str(identity["inline"])):
                bad("input_hash", "%s carries a malformed inline hash" % where)
            if "inline" in identity and set(identity) - {"inline", "suffix"}:
                bad("input", "%s names inline content and other input fields beside it" % where)
            if "path" in identity and (os.path.isabs(str(identity["path"])) or
                                       ".." in str(identity["path"]).split("/")):
                bad("input_path", "%s names %r, which is outside the tree"
                    % (where, identity["path"]))
        key = (step.get("tool"), side, canonical(identity))
        if key in seen:
            bad("duplicate_step", "%s repeats an earlier sample of %s" % (where, step.get("tool")))
        seen.add(key)
        if side == "positive":
            positives += 1
        else:
            negatives += 1

    denominators = document.get("denominators") or {}
    expected = {"positives": positives, "negatives": negatives, "samples": positives + negatives}
    for name, value in expected.items():
        if denominators.get(name) != value:
            bad("denominator", "the plan states %s=%r and its own steps hold %d. One of the two "
                               "is wrong, and a report written over the wrong one is the defect "
                               "this plan exists to prevent" % (name, denominators.get(name), value))

    if steps:
        if document.get("fixture_set_hash") != fixture_set_hash(steps):
            bad("fixture_set_hash", "the plan's fixture_set_hash does not describe its own steps")

    network = document.get("network") or {}
    if network.get("mode") not in NETWORK_MODES:
        bad("network_mode", "network.mode is %r; it is one of %s"
            % (network.get("mode"), ", ".join(NETWORK_MODES)))
    if not isinstance(network.get("expected_requests"), int):
        bad("expected_requests", "the plan does not state how many requests it expects, so a "
                                 "deviation cannot be noticed")
    if not isinstance(network.get("expected_connections"), int):
        bad("expected_connections",
            "the plan does not state the floor of connections its samples need, so a run that "
            "judged none cannot be told from a run that judged what it should")
    if network.get("mode") == "scoped" and not network.get("scope"):
        bad("scope", "a scoped run with no scope is a run with no limit")
    if "created_at" in document:
        bad("created_at",
            "the plan carries a creation timestamp and the hash covers the whole document, so "
            "the same content would hash differently every time it was generated. The time "
            "belongs beside the plan, not in it: a plan with a timestamp is refused rather "
            "than hashed with a field a reader could change without the hash noticing")
    release_rows = document.get("release_conditions")
    if not isinstance(release_rows, list):
        bad("release_conditions",
            "the plan does not carry a release_conditions list, so a release condition has "
            "nowhere to be declared")
        release_rows = []
    # Permanent, schema-level: a fact is declared once. This says nothing about how many
    # conditions a plan may have - only that the same code cannot appear twice, in one list
    # or across the two.
    stop_codes = [str(row.get("code")) for row in document.get("stop_conditions") or []]
    release_codes = [str(row.get("code")) for row in release_rows]
    duplicated = sorted({code for code in stop_codes + release_codes
                         if (stop_codes + release_codes).count(code) > 1})
    if duplicated:
        bad("guard_rows_duplicated",
            "these guard codes are declared more than once across the two lists: %s. One fact "
            "declared twice would be counted twice" % ", ".join(duplicated))
    # This plan's own declaration, compared with its own rows. A count that changes changes
    # this declaration, which the diff shows and a new approval covers.
    declared = document.get("guard_row_counts")
    if not isinstance(declared, dict):
        bad("guard_row_counts",
            "the plan does not declare how many rows each guard list carries, so a row that "
            "appeared or vanished would not be a visible change")
    else:
        for name, rows in (("stop_conditions", stop_codes), ("release_conditions", release_codes)):
            if declared.get(name) != len(rows):
                bad("guard_row_counts",
                    "the plan declares %r %s rows and carries %d: the declaration and the rows "
                    "are one fact and they disagree" % (declared.get(name), name, len(rows)))
    attempts = document.get("attempts")
    if not isinstance(attempts, dict) or not str(attempts.get("path") or "").strip():
        bad("attempts",
            "the plan does not say where the ledger of attempts lives, so the evidence of an "
            "aborted measurement is a file in a directory something else may clean up")
    hosts = network.get("expected_hosts")
    if not isinstance(hosts, list) or any(not str(item or "").strip() for item in hosts):
        bad("expected_hosts",
            "the plan does not list the hosts its own fixtures reach, so a refused connection "
            "cannot be told between the plan contradicting itself and an attempt outside the "
            "approved scope - one pauses and the other stops, and the record has to say which")

    writes = document.get("writes")
    if not isinstance(writes, list) or not writes:
        bad("writes", "the plan permits no write, so there is nothing for it to authorise")
    else:
        for entry in writes:
            path = str((entry or {}).get("path") or "")
            if not path or os.path.isabs(path) or ".." in path.split("/"):
                bad("write_path", "%r is not a path inside this repository" % (path,))
            if path.count(PLAN_PLACEHOLDER) > 1:
                bad("write_path", "%r names the plan placeholder more than once" % (path,))
            if path.count(RUN_PLACEHOLDER) > 1:
                bad("write_path", "%r names the run placeholder more than once" % (path,))
            if RUN_PLACEHOLDER in path and "actual-" not in path and "receipt-" not in path:
                bad("write_path",
                    "%r carries the run placeholder in a path that is not a run's record"
                    % (path,))
        if not any(str((entry or {}).get("path") or "")
                   == "docs/runs/<plan>/" + INSTRUMENT_NAME for entry in writes):
            bad("instrument_write",
                "the plan does not permit writing docs/runs/<plan>/%s, so the manifest it binds "
                "cannot be stored beside it and the hash would name a file that may not exist"
                % INSTRUMENT_NAME)

    secrets = document.get("secrets")
    if not isinstance(secrets, list):
        bad("secrets", "secrets is a list of names, empty when there are none")
    else:
        for entry in secrets:
            name = str((entry or {}).get("name") or "")
            if not SECRET_NAME_RE.match(name):
                bad("secret_name",
                    "secrets carry names and never values: %r is not an environment variable "
                    "name" % (name,))
            extra = sorted(set(entry or {}) - {"name", "required", "why"})
            if extra:
                bad("secret_field", "a secret entry carries only name, required and why; it "
                                    "carries %s" % ", ".join(extra))

    conditions = document.get("stop_conditions")
    if not isinstance(conditions, list) or not conditions:
        bad("stop_conditions", "a plan with no stop condition runs until it finishes or fails")
    else:
        for entry in conditions:
            if (entry or {}).get("action") not in STOP_ACTIONS:
                bad("stop_action", "stop condition %r has action %r; it is one of %s"
                    % ((entry or {}).get("code"), (entry or {}).get("action"),
                       ", ".join(STOP_ACTIONS)))

    for text in _strings(document):
        if _value_shaped(text):
            bad("secret_value_found",
                "a string in this plan is shaped like a credential, and a plan carries the "
                "names of secrets and never their values. Nothing is redacted: the plan is "
                "refused")
            break

    if "plan_sha256" in document and document["plan_sha256"] != plan_hash(document):
        bad("plan_hash_stale",
            "the plan's hash does not describe the plan: it was edited after it was hashed. "
            "A plan is immutable; make a new one")
    return found


def validate(document: Dict[str, Any], root: Optional[str] = None) -> None:
    """Raise on the first thing wrong, with every problem in the message."""
    found = problems(document, root=root)
    if found:
        raise PlanError(found[0]["code"], "; ".join(item["detail"] for item in found))


# --------------------------------------------------------------------------
# Storing a plan: written once, never replaced
# --------------------------------------------------------------------------
def plan_directory(directory: Optional[str] = None, root: Optional[str] = None) -> str:
    """Where the plan, its approval and its records live: in the tree, beside the report.

    A record in an uncommitted directory is a local ritual, not published evidence. The
    default is `docs/runs` under the tree the run belongs to, so a reader gets the plan, the
    approval, the record and the receipt in the same commit as the number they describe.
    `directory` overrides it for a run whose evidence is staged somewhere else, and
    `ARSENAL_RUN_PLANS` overrides it for a machine that keeps records apart from the tree.
    """
    if directory:
        return os.path.abspath(directory)
    configured = os.environ.get(PLAN_DIR_ENV)
    if configured:
        return os.path.abspath(configured)
    return os.path.join(os.path.abspath(root or ROOT), "docs", "runs")


def directory_for(plan_sha256: str, directory: Optional[str] = None,
                  root: Optional[str] = None) -> str:
    return os.path.join(plan_directory(directory, root), plan_sha256)


def save(document: Dict[str, Any], directory: Optional[str] = None,
         root: Optional[str] = None) -> str:
    """Write the plan where its approval will look for it. Refuses to overwrite a different one."""
    validate(document, root=root)
    digest = document.get("plan_sha256") or plan_hash(document)
    target = os.path.join(directory_for(digest, directory), "plan.json")
    if os.path.isfile(target):
        existing = load(target, root=root)
        if existing.get("plan_sha256") != digest:
            raise PlanError("plan_not_immutable",
                            "%s already holds a plan with a different hash" % target)
        return target
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")
    # The manifest of the measured subject, written by the same function that stores the plan:
    # the plan carries one hash and this is the file it names, so a reader who opens the plan's
    # directory finds both or is told which one is missing.
    ensure_instrument(document, directory=directory, root=root)
    # The generation time is written here, by the one function that puts a plan on disk, and
    # not by whichever command happened to call it: a caller that saves a plan records when
    # that content was generated, and a caller that only builds one in memory has nothing on
    # disk to date. Written once, so it is the first generation of this content.
    generated = os.path.join(os.path.dirname(target), GENERATED_NAME)
    if not os.path.isfile(generated):
        with open(generated, "w", encoding="utf-8") as handle:
            json.dump({"plan_sha256": digest,
                       "generated_at": datetime.datetime.now(
                           datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
                      handle, indent=2, sort_keys=True)
            handle.write("\n")
    return target


def load(path: str, root: Optional[str] = None) -> Dict[str, Any]:
    """Read a plan and refuse one that was edited after it was written."""
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle, object_pairs_hook=_no_duplicate_keys)
    except PlanError:
        raise
    except (OSError, ValueError) as exc:
        raise PlanError("plan_unreadable", "%s could not be read as JSON: %s" % (path, exc))
    validate(document, root=root)
    if document.get("plan_sha256") != plan_hash(document):
        raise PlanError("plan_hash_stale",
                        "%s was edited after it was hashed: the hash it carries does not "
                        "describe the document" % path)
    return document
