# -*- coding: utf-8 -*-
"""Every count the project states, computed from the rows it is about.

A count in a sentence is a promise that whoever changes the rows will change the
sentence. That promise is broken quietly. The README stated 153 ids in the
registry while the registry held 165, because twelve tools were registered after
the sentence was written and nothing recomputed it. A more careful reader is not
the fix; one place that computes each number from its rows is, with the predicate
that defines the set written beside it, and a test that fails when a sentence
disagrees with it.

Two counts that mean two different things are fine, and this module keeps them
apart on purpose. `registry_records` (every id the catalogue has carried) and
`live_tools` (the ones the site lists) are different sets. `live_tools` and
`authored_forge` are the same total over different rows: 84 and 84, sharing 33.
A reader who meets two numbers can look both up here and see which predicate
defines each.

The rule this module exists to keep:

    A number a document states is either computed here, or it is the record of a
    dated run, and the sentence says which.

What is deliberately not here: reachability (which canonical tools the hunt loop
can call). That count has its own owner and its own generator,
`scripts/wiring_audit.py` and `docs/WIRING-AUDIT.md`, because it is computed
from the angle list rather than from the registry, and two owners for one number
is the defect this module is meant to remove.
"""
from __future__ import annotations

import glob
import json
import os
import subprocess
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_JSON = "data/tools.json"
OUTPUT_CLASSES = "config/tool_output_classes.json"
SCRIPTS = "data/scripts"
REVIEWS = "data/reviews"


def _live(tool: Dict[str, Any]) -> bool:
    return not tool.get("deprecated")


def _retired(tool: Dict[str, Any]) -> bool:
    return bool(tool.get("deprecated"))


def _manual(tool: Dict[str, Any]) -> bool:
    return bool(tool.get("is_manual"))


def _author(tool: Dict[str, Any]) -> str:
    return str(tool.get("author") or "")


def _forge(tool: Dict[str, Any]) -> bool:
    return _author(tool).startswith("Autonomous Forge")


def _hunt(tool: Dict[str, Any]) -> bool:
    return _author(tool).startswith("hunt agent")


def _nsmso(tool: Dict[str, Any]) -> bool:
    return _author(tool) == "NSMSO"


def _basename(path: str) -> str:
    return os.path.basename(path)


class Rows:
    """The rows every count is computed from: the registry, the scripts, the reviews.

    `from_worktree` reads them from a checkout; `from_commit` reads them from a
    commit, so a document that records a past measurement can be checked against
    the rows that measurement was taken on.
    """

    def __init__(self, tools: Sequence[Dict[str, Any]], scripts: Sequence[str],
                 reviews: Sequence[str], root: str | None = None,
                 commit: str | None = None):
        self.tools = list(tools)
        self.scripts = list(scripts)
        self.reviews = list(reviews)
        self.root = root
        self.commit = commit
        self._counter: tuple | None = None
        self._declarations: Dict[str, Any] | None = None

    def source(self, relative_path: str) -> str | None:
        """The text of one file, from the checkout or from the commit.

        A count that reads what a script does, rather than only its name, has to
        be computable both ways: from the worktree for today's page, and from a
        commit for a document that records a past measurement.
        """
        if self.commit:
            done = subprocess.run(
                ["git", "-C", self.root or ROOT, "show",
                 "%s:%s" % (self.commit, relative_path)],
                capture_output=True, text=True,
            )
            return done.stdout if done.returncode == 0 else None
        try:
            with open(os.path.join(self.root or ROOT, relative_path), "r",
                      encoding="utf-8-sig", errors="replace") as handle:
                return handle.read()
        except OSError:
            return None

    def class_declarations(self) -> Dict[str, Any]:
        """The two blocks of `config/tool_output_classes.json`, read the same way as rows.

        `tools` holds the tools whose output is classified; `unclassified` holds the tools
        deliberately given no class, each with its reason. The second block exists so a
        tool that produces no vulnerability class is still counted: it is left out of the
        class count by a decision that is written down, not by being forgotten.
        """
        if self._declarations is None:
            text = self.source(OUTPUT_CLASSES)
            try:
                document = json.loads(text) if text else {}
            except ValueError:
                document = {}
            if not isinstance(document, dict):
                document = {}
            self._declarations = {"tools": document.get("tools") or {},
                                 "unclassified": document.get("unclassified") or {}}
        return self._declarations

    def counter_split(self) -> tuple:
        """Live tools that keep the counter, and live tools that never call it.

        Computed once per set of rows, because each answer reads and parses a
        script and the two counts are the same pass split in two.
        """
        if self._counter is None:
            from engine import verdict as verdict_module

            kept = without = 0
            for tool in self.tools:
                if not _live(tool):
                    continue
                path = str(tool.get("file_path") or "")
                text = self.source(path) if path else None
                if text and verdict_module.keeps_the_count_in_source(text):
                    kept += 1
                else:
                    without += 1
            self._counter = (kept, without)
        return self._counter

    @classmethod
    def from_worktree(cls, root: str | None = None) -> "Rows":
        root = os.path.abspath(root or ROOT)
        with open(os.path.join(root, TOOLS_JSON), "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        tools = payload.get("tools", []) if isinstance(payload, dict) else payload
        scripts = sorted(glob.glob(os.path.join(root, SCRIPTS, "*.py")))
        reviews = sorted(glob.glob(os.path.join(root, REVIEWS, "*.md")))
        relative = lambda paths: [os.path.relpath(p, root).replace(os.sep, "/") for p in paths]
        return cls(tools, relative(scripts), relative(reviews), root)

    @classmethod
    def from_commit(cls, sha: str, root: str | None = None) -> "Rows":
        root = os.path.abspath(root or ROOT)

        def git(*args: str) -> str:
            return subprocess.run(
                ["git", "-C", root] + list(args),
                capture_output=True, text=True, check=True,
            ).stdout

        payload = json.loads(git("show", "%s:%s" % (sha, TOOLS_JSON)))
        tools = payload.get("tools", []) if isinstance(payload, dict) else payload
        tree = git("ls-tree", "-r", "--name-only", sha, SCRIPTS, REVIEWS).split("\n")
        scripts = [p for p in tree if p.startswith(SCRIPTS + "/") and p.endswith(".py")]
        reviews = [p for p in tree if p.startswith(REVIEWS + "/") and p.endswith(".md")]
        return cls(tools, scripts, reviews, root, commit=sha)


# (name, what it counts, the rows it is counted from, how it is counted)
DEFINITIONS: Sequence[tuple] = (
    ("registry_records",
     "every record in the registry, live and retired: one per id the catalogue has "
     "ever carried. This is the number the README means by \"ids in the registry\"",
     TOOLS_JSON, lambda r: len(r.tools)),
    ("live_tools",
     "records whose `deprecated` is not true: the tools the site lists and the "
     "pipeline can call. This is the number a visitor meets on the page. It is NOT the "
     "funnel's `executable` figure: executable means a production path that can run the "
     "tool and the binary and its version installed, and the two definitions coincide "
     "only where that is shown record by record",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _live(t))),
    ("retired_aliases",
     "records whose `deprecated` is true: ids kept so an old link still resolves, "
     "each naming the tool that replaced it in `replaced_by`",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _retired(t))),
    ("manual_tools",
     "records whose `is_manual` is true: written by hand rather than generated, "
     "badged Custom on the site. Live and retired together",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _manual(t))),
    ("live_manual",
     "live records whose `is_manual` is true",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _live(t) and _manual(t))),
    ("retired_manual",
     "retired records whose `is_manual` is true",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _retired(t) and _manual(t))),
    ("live_generated",
     "live records that are not marked manual",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _live(t) and not _manual(t))),
    ("retired_generated",
     "retired records that are not marked manual",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _retired(t) and not _manual(t))),
    ("authored_forge",
     "records whose `author` starts with \"Autonomous Forge\": generated by the "
     "forge, live and retired together",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _forge(t))),
    ("authored_nsmso",
     "records whose `author` is \"NSMSO\"",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _nsmso(t))),
    ("authored_hunt",
     "records whose `author` starts with \"hunt agent\": the hunt agent's tools",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _hunt(t))),
    ("authored_not_forge",
     "records not authored by the forge: NSMSO's tools and the hunt agent's, live "
     "and retired together",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if not _forge(t))),
    ("live_forge_authored",
     "live records authored by the forge",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _live(t) and _forge(t))),
    ("live_other_authored",
     "live records not authored by the forge",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _live(t) and not _forge(t))),
    ("retired_forge_authored",
     "retired records authored by the forge",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _retired(t) and _forge(t))),
    ("retired_other_authored",
     "retired records not authored by the forge",
     TOOLS_JSON, lambda r: sum(1 for t in r.tools if _retired(t) and not _forge(t))),
    ("tool_scripts",
     "files in `data/scripts` ending in `.py` whose name does not start with an "
     "underscore: the files that are tools",
     SCRIPTS, lambda r: sum(1 for p in r.scripts if not _basename(p).startswith("_"))),
    ("shared_modules",
     "files in `data/scripts` whose name starts with an underscore: modules the "
     "tools import, which have no entry point and no registry record",
     SCRIPTS, lambda r: sum(1 for p in r.scripts if _basename(p).startswith("_"))),
    ("script_files",
     "every `.py` file in `data/scripts`, tools and shared modules together",
     SCRIPTS, lambda r: len(r.scripts)),
    ("review_files",
     "every `.md` file in `data/reviews`",
     REVIEWS, lambda r: len(r.reviews)),
    ("scripts_with_two_ids",
     "scripts that more than one registry record points at, which is why there are "
     "more ids than scripts",
     TOOLS_JSON, lambda r: sum(
         1 for path in {t.get("file_path") for t in r.tools}
         if sum(1 for t in r.tools if t.get("file_path") == path) > 1)),
    ("function_groups",
     "distinct `function_group` values across every record, live and retired",
     TOOLS_JSON, lambda r: len({t.get("function_group") for t in r.tools})),
    ("live_function_groups",
     "distinct `function_group` values across the live records",
     TOOLS_JSON, lambda r: len({t.get("function_group") for t in r.tools if _live(t)})),
    ("categories",
     "distinct `category` values across every record",
     TOOLS_JSON, lambda r: len({t.get("category") for t in r.tools})),
    ("live_with_script",
     "live records whose `file_path` is a script on disk",
     TOOLS_JSON, lambda r: sum(
         1 for t in r.tools if _live(t) and t.get("file_path") in set(r.scripts))),
    ("live_with_review",
     "live records whose `review_path` is a review on disk",
     TOOLS_JSON, lambda r: sum(
         1 for t in r.tools if _live(t) and t.get("review_path") in set(r.reviews))),
    ("counter_tools",
     "live records whose script calls the counter that makes `requests_sent` real, "
     "read from the script's syntax tree: the tools whose runs can report no finding "
     "in the scope they checked rather than `not-checked`",
     TOOLS_JSON + " + " + SCRIPTS, lambda r: r.counter_split()[0]),
    ("tools_classified",
     "live records with a row in that file's `tools` block: the tool's output is classified, "
     "and the row says which classes it can produce and why. A row in the separate "
     "`unclassified` block is not one of these",
     OUTPUT_CLASSES, lambda r: len([t for t in r.tools if _live(t)
                                    and str(t.get("id")) in r.class_declarations()["tools"]])),
    ("tools_unclassified",
     "live records recorded in that file's `unclassified` block: the tool is deliberately "
     "given no output class, because what it produces is not a vulnerability class. "
     "Recorded rather than omitted, so it is counted and does not vanish from the class "
     "count",
     OUTPUT_CLASSES, lambda r: len([t for t in r.tools if _live(t)
                                    and str(t.get("id")) in r.class_declarations()["unclassified"]])),
    ("class_rows_outside_the_registry",
     "rows in that file's `tools` block that name an id the registry does not carry: the "
     "manual procedures the file also classifies. Counted so the file's own rows reconcile - "
     "`tools_classified` plus this is every classified row in the file",
     OUTPUT_CLASSES, lambda r: len([key for key in r.class_declarations()["tools"]
                                    if key not in {str(t.get("id")) for t in r.tools}])),
    ("tools_with_a_class_decision",
     "the two together, live only: live tools whose output is classified and live tools "
     "whose output is explicitly unclassified",
     OUTPUT_CLASSES, lambda r: len([t for t in r.tools if _live(t)
                                    and (str(t.get("id")) in r.class_declarations()["tools"]
                                         or str(t.get("id")) in r.class_declarations()["unclassified"])])),
    ("live_tools_without_a_class_decision",
     "live records with neither a row in that file's `tools` block nor an entry in its "
     "`unclassified` block: the live tools whose output class is a decision still waiting. "
     "Retired ids are not in this set - an id kept so an old link resolves is not a tool "
     "that runs, so it is not awaiting a decision about what it produces",
     OUTPUT_CLASSES, lambda r: len([t for t in r.tools if _live(t)
                                    and str(t.get("id")) not in r.class_declarations()["tools"]
                                    and str(t.get("id")) not in r.class_declarations()["unclassified"]])),
    ("live_tools_without_counter",
     "live records whose script never calls the counter: their runs read "
     "`not-checked` until they count what they do",
     TOOLS_JSON + " + " + SCRIPTS, lambda r: r.counter_split()[1]),
)

NAMES: Sequence[str] = tuple(name for name, _, _, _ in DEFINITIONS)


def counts(rows: Rows | None = None) -> Dict[str, Dict[str, Any]]:
    """Every count, with the predicate and the rows it was computed from."""
    rows = rows or Rows.from_worktree()
    out: Dict[str, Dict[str, Any]] = {}
    for name, predicate, source, compute in DEFINITIONS:
        out[name] = {"value": int(compute(rows)), "predicate": predicate, "source": source}
    return out


def value(name: str, rows: Rows | None = None) -> int:
    """One count, by name. Raises KeyError for a name that is not defined here."""
    table = counts(rows)
    if name not in table:
        raise KeyError("no count named %r; the names are: %s" % (name, ", ".join(NAMES)))
    return table[name]["value"]


# Arithmetic the table must satisfy, so a decomposition is checked rather than typed.
DECOMPOSITIONS: Sequence[tuple] = (
    ("registry_records", ("live_tools", "retired_aliases")),
    ("registry_records", ("authored_forge", "authored_not_forge")),
    ("live_tools", ("live_generated", "live_manual")),
    ("retired_aliases", ("retired_generated", "retired_manual")),
    ("live_tools", ("live_forge_authored", "live_other_authored")),
    ("retired_aliases", ("retired_forge_authored", "retired_other_authored")),
    ("authored_forge", ("live_forge_authored", "retired_forge_authored")),
    ("authored_not_forge", ("live_other_authored", "retired_other_authored")),
    ("tools_with_a_class_decision", ("tools_classified", "tools_unclassified")),
    ("live_tools", ("tools_with_a_class_decision", "live_tools_without_a_class_decision")),
    ("script_files", ("tool_scripts", "shared_modules")),
    ("live_tools", ("counter_tools", "live_tools_without_counter")),
)


def decompositions(table: Dict[str, Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
    """Each decomposition with its arithmetic, and whether the arithmetic holds."""
    table = table or counts()
    out = []
    for whole, parts in DECOMPOSITIONS:
        total = table[whole]["value"]
        terms = [table[part]["value"] for part in parts]
        out.append({
            "statement": "%s = %s" % (whole, " + ".join(parts)),
            "arithmetic": "%d = %s" % (total, " + ".join(str(n) for n in terms)),
            "holds": total == sum(terms),
            "whole": whole,
            "parts": list(parts),
        })
    return out


SNAPSHOT_PATH = os.path.join("docs", ".counts-snapshots.json")


def snapshot(sha: str, root: str | None = None) -> Dict[str, Any]:
    """The counts at a commit, with the ids it held, for a document that records a
    measurement taken then."""
    root = os.path.abspath(root or ROOT)
    rows = Rows.from_commit(sha, root)
    resolved = subprocess.run(
        ["git", "-C", root, "rev-parse", sha], capture_output=True, text=True, check=True
    ).stdout.strip()
    committed_at = subprocess.run(
        ["git", "-C", root, "show", "-s", "--format=%cI", resolved],
        capture_output=True, text=True, check=True).stdout.strip()
    subject = subprocess.run(
        ["git", "-C", root, "show", "-s", "--format=%s", resolved],
        capture_output=True, text=True, check=True).stdout.strip()
    table = counts(rows)
    return {
        "sha": resolved,
        "committed_at": committed_at,
        "subject": subject,
        "counts": {name: table[name]["value"] for name in NAMES},
        "ids": sorted(str(t.get("id")) for t in rows.tools),
    }


def load_snapshots(root: str | None = None) -> Dict[str, Any]:
    path = os.path.join(os.path.abspath(root or ROOT), SNAPSHOT_PATH)
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle).get("commits", {})


def snapshot_problems(commits: Dict[str, Any], names: Optional[Sequence[str]] = None) -> List[str]:
    """What is wrong with the recorded snapshots, and why completeness is asked of one.

    A historical snapshot can only record the counts that existed at the commit it was
    taken at: demanding today's names from an older record would force today's numbers
    into a past commit, which is the lie this module exists to catch. So completeness is
    asked of the newest snapshot only - it must carry every current name - while every
    snapshot, old or new, must still resolve to a commit and say when it was taken. A
    count added without a snapshot therefore fails, which is the teeth.
    """
    problems: List[str] = []
    if not commits:
        return ["no snapshot is recorded at all"]
    wanted = list(names if names is not None else NAMES)
    for sha, record in commits.items():
        if not str(record.get("sha", "")).startswith(sha):
            problems.append("%s does not resolve to a commit" % sha)
        if not record.get("committed_at"):
            problems.append("%s does not record when it was committed" % sha)
    newest_sha = max(commits, key=lambda key: (commits[key].get("committed_at") or "", key))
    missing = [name for name in wanted if name not in (commits[newest_sha].get("counts") or {})]
    if missing:
        problems.append(
            "the newest snapshot %s does not record %s; record one with: "
            "python3 scripts/tally.py --snapshot <sha>" % (newest_sha, missing))
    return problems


def snapshot_value(sha: str, name: str, root: str | None = None) -> int:
    """A count as it stood at a commit. Raises KeyError with the command that fixes it."""
    commits = load_snapshots(root)
    if sha not in commits:
        raise KeyError(
            "no snapshot for %s; record it with: python3 scripts/tally.py --snapshot %s"
            % (sha, sha))
    recorded = commits[sha].get("counts", {})
    if name not in recorded:
        raise KeyError("snapshot %s does not record %r; regenerate it" % (sha, name))
    return int(recorded[name])
