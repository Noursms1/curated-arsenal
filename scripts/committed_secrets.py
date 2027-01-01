#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The gate behind "no committed secrets": the tracked tree, read by the engine.

    python3 scripts/committed_secrets.py --check           # what CI runs
    python3 scripts/committed_secrets.py --write-baseline  # re-measure, by hand, never in CI

What this replaces, and why the old shape could not carry the claim: the CI job named
"no committed secrets" ran one case-sensitive `grep` over five extensions, with a pattern
that stopped at a quotation mark. On the cases it let through - a quoted
`api_key = "..."` in a `.py`, a quoted `PASSWORD = "..."`, a `ghp_...` in a `.sh`, a PEM
header in a `.txt`, an `sk_live_...` in a `.md` - the engine's own detector found every
one. The detector was not the gap; nothing called it on this repository's own tree.

Four rules, each a property of the run rather than a sentence:

* **The scope is the module's scope.** Every tracked file goes through
  `engine.secrets.scan_paths` - provider shapes, the assignment shape, entropy - so the
  gate cannot be narrower than the detector it claims to run. What the module skips
  (binary files, files over `engine.secrets.MAX_BYTES`, files it cannot read) is named
  and counted: a scan that stops somewhere and reports "clean" is the defect this
  replaces.
* **A hit is named by path, detector, shape, value fingerprint and the number of copies,
  never by line.** A line number moves when a line is added above it; a fingerprint does
  not. The baseline is `cases/committed-secrets-baseline.json`, and every hit is either
  named there with a written reason or the gate fails.
* **The baseline is a measurement, not a permission.** A hit that appeared fails, and so
  does an entry that is gone or whose count changed: the tree changed, so the number is
  re-taken rather than carried. A fingerprint in the baseline is a known, reviewed,
  non-live value; a live secret found by this gate is removed and rotated, not named.
* **A tracked `.env` fails by name.** `.env` and `.env.*` are where a credential is
  committed by accident, whatever the file holds; only an explicit example
  (`.env.example`, `.env.sample`) may be tracked.

The output carries the path, the line, the shape and the redacted value. The raw value
never leaves the module and never reaches a log.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import secrets  # noqa: E402
from engine.secret_precision import judge  # noqa: E402

BASELINE = os.path.join(ROOT, "cases", "committed-secrets-baseline.json")
EXAMPLES = (".env.example", ".env.sample")
DETECTOR = "engine.secrets.scan_paths"

WHAT_THIS_IS = (
    "The secret-shaped values this tree held when the gate was last measured, each with the "
    "detector that found it, a fingerprint of the value, the number of copies, and the reason "
    "it is allowed. A hit not named here fails the gate, and so does an entry that is no "
    "longer in the tree or whose count changed: this file is a measurement, so it is re-taken "
    "rather than edited. A fingerprint here means a known, reviewed, non-live value; a live "
    "credential found by the gate is removed and rotated, never named here.")


def tracked(root: str = ROOT) -> List[str]:
    """Every file git tracks under `root`, in a stable order."""
    listing = subprocess.check_output(["git", "-C", root, "ls-files", "-z"], text=True)
    return sorted(rel for rel in listing.split("\0") if rel)


def _kind(root: str, rel: str) -> Optional[str]:
    try:
        with open(os.path.join(root, rel), "rb") as handle:
            head = handle.read(1024)
    except OSError:
        return None
    return "binary" if b"\x00" in head else "text"


def scan(root: str = ROOT, paths: Optional[List[str]] = None
         ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Hits with fingerprints, and the population they were found in."""
    paths = tracked(root) if paths is None else list(paths)
    population: Dict[str, Any] = {
        "tracked_files": len(paths), "scanned": 0, "skipped_binary": 0,
        "skipped_over_cap": 0, "skipped_unreadable": 0,
        "skipped": {"binary": [], "over_cap": [], "unreadable": []}}
    readable: List[str] = []
    for rel in paths:
        try:
            size = os.path.getsize(os.path.join(root, rel))
        except OSError:
            population["skipped_unreadable"] += 1
            population["skipped"]["unreadable"].append(rel)
            continue
        if size > secrets.MAX_BYTES:
            population["skipped_over_cap"] += 1
            population["skipped"]["over_cap"].append(rel)
            continue
        kind = _kind(root, rel)
        if kind is None:
            population["skipped_unreadable"] += 1
            population["skipped"]["unreadable"].append(rel)
        elif kind == "binary":
            population["skipped_binary"] += 1
            population["skipped"]["binary"].append(rel)
        else:
            readable.append(rel)
    population["scanned"] = len(readable)
    hits = secrets.scan_paths([os.path.join(root, rel) for rel in readable],
                              fingerprints=True)
    for hit in hits:
        hit["path"] = os.path.relpath(hit["path"], root).replace(os.sep, "/")
    return hits, population


def env_files(paths: List[str]) -> List[str]:
    """Tracked `.env` files, except the explicit examples."""
    out = []
    for rel in paths:
        name = os.path.basename(rel)
        if name == ".env" or (name.startswith(".env.") and name not in EXAMPLES):
            out.append(rel)
    return out


def load(path: str = BASELINE) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _line_text(root: str, hit: Dict[str, Any]) -> str:
    try:
        with open(os.path.join(root, hit["path"]), encoding="utf-8", errors="replace") as h:
            lines = h.read().splitlines()
    except OSError:
        return ""
    number = hit.get("line") or 0
    return lines[number - 1] if 0 < number <= len(lines) else ""


def verdict(root: str, hit: Dict[str, Any]) -> Tuple[str, str]:
    """What the precision layer says about the line the hit sits on."""
    result = judge(_line_text(root, hit))
    return result.get("verdict") or "", result.get("reason") or ""


def _key(entry: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
    """What a hit is matched on. The line is not here on purpose: it drifts."""
    return (entry["path"], entry.get("detector") or DETECTOR, entry["shape"],
            entry["fingerprint"], entry.get("precision") or "")


def judge_hits(root: str, hits: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every hit with the precision layer's verdict on its own line, and its own reason.

    Per hit, not per value: the same value appears as a value in one file and as prose in
    another, and a count that merged the two would report one verdict for both.
    """
    judged = []
    for hit in hits:
        said, why = verdict(root, hit)
        entry = dict(hit, precision=said)
        if said == "refuse":
            # The layer's own judgement is a recorded reason: it names the rule that refused
            # the line, which a reader can disagree with by name.
            entry["reason"] = "the precision layer refuses this line: %s" % why
        else:
            entry["reason"] = ""
        judged.append(entry)
    return judged


def check(root: str = ROOT, baseline: Optional[Dict[str, Any]] = None,
          paths: Optional[List[str]] = None) -> Dict[str, Any]:
    """Every hit against the baseline. Nothing is written here."""
    paths = tracked(root) if paths is None else list(paths)
    baseline = load() if baseline is None else baseline
    hits, population = scan(root, paths)
    judged = judge_hits(root, hits)
    counts: Dict[Tuple[str, str, str, str, str], int] = {}
    for hit in judged:
        counts[_key(hit)] = counts.get(_key(hit), 0) + 1
    named = {_key(entry): entry for entry in baseline.get("hits", [])}
    new = [hit for hit in judged if _key(hit) not in named]
    stale = [entry for entry in baseline.get("hits", []) if _key(entry) not in counts]
    changed = [entry for entry in baseline.get("hits", [])
               if _key(entry) in counts and int(entry.get("count", 1)) != counts[_key(entry)]]
    unexplained = [entry for entry in baseline.get("hits", [])
                   if not (entry.get("reason") or "").strip()]
    dotenv = env_files(paths)
    return {"ok": not (new or stale or changed or unexplained or dotenv),
            "new": new, "stale": stale, "changed": changed, "unexplained": unexplained,
            "env": dotenv, "population": population, "hits": len(judged),
            "named": len(baseline.get("hits", [])),
            "accepted_hits": sum(1 for hit in judged if hit["precision"] == "accept"),
            "refused_hits": sum(1 for hit in judged if hit["precision"] == "refuse")}


def report(result: Dict[str, Any]) -> str:
    lines: List[str] = []
    for hit in result["new"]:
        lines.append("NEW       %s:%s  %s  %s  %s  %s" % (
            hit["path"], hit.get("line"), hit["shape"], hit["precision"],
            hit["fingerprint"], hit["value_redacted"]))
    for entry in result["stale"]:
        lines.append("GONE      %s  %s  %s  the baseline names a hit the tree no longer holds" % (
            entry["path"], entry["shape"], entry["fingerprint"]))
    for entry in result["changed"]:
        lines.append("COUNT     %s  %s  %s  the baseline says %s, the tree holds a different "
                     "number" % (entry["path"], entry["shape"], entry["fingerprint"],
                                 entry.get("count", 1)))
    for entry in result["unexplained"]:
        lines.append("NOREASON  %s  %s  %s  an accepted hit needs a written reason" % (
            entry["path"], entry["shape"], entry["fingerprint"]))
    for rel in result["env"]:
        lines.append("DOTENV    %s  a tracked .env fails by name; only .env.example and "
                     ".env.sample may be tracked" % rel)
    population = result["population"]
    lines.append("%d of %d tracked file(s) scanned (%d binary, %d over the size cap, "
                 "%d unreadable), %d hit(s): %d accepted, %d refused by the precision layer, "
                 "%d named in the baseline" % (
                     population["scanned"], population["tracked_files"],
                     population["skipped_binary"], population["skipped_over_cap"],
                     population["skipped_unreadable"], result["hits"],
                     result["accepted_hits"], result["refused_hits"], result["named"]))
    if not result["ok"]:
        lines.append("FAILED: %d new, %d gone, %d changed, %d without a reason, "
                     "%d tracked .env file(s)" % (
                         len(result["new"]), len(result["stale"]), len(result["changed"]),
                         len(result["unexplained"]), len(result["env"])))
    return "\n".join(lines)


def _commit(root: str) -> str:
    try:
        return subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"],
                                       text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def write_baseline(root: str = ROOT, path: str = BASELINE) -> int:
    """Re-measure. A reason that is already written is kept; a new accepted hit has none."""
    hits, population = scan(root)
    judged = judge_hits(root, hits)
    previous: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    base: Optional[Dict[str, Any]] = None
    if os.path.exists(path):
        earlier = load(path)
        previous = {_key(entry): entry for entry in earlier.get("hits", [])}
        # The measurement the gate was asked for, kept beside the one it takes now: main's
        # numbers are what the work was judged on, and a re-measure must not erase them.
        base = (earlier.get("measured_on") or {}).get("base")
    counts: Dict[Tuple[str, str, str, str, str], int] = {}
    entries: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    for hit in judged:
        key = _key(hit)
        counts[key] = counts.get(key, 0) + 1
        if key in entries:
            continue
        entries[key] = {"path": hit["path"], "detector": DETECTOR, "shape": hit["shape"],
                        "fingerprint": hit["fingerprint"], "line": hit.get("line"),
                        "value_redacted": hit["value_redacted"],
                        "precision": hit["precision"],
                        "reason": (previous.get(key) or {}).get("reason")
                        or hit["reason"]}
    for key, entry in entries.items():
        entry["count"] = counts[key]
    accepted = sum(entry["count"] for entry in entries.values()
                   if entry["precision"] == "accept")
    refused = sum(entry["count"] for entry in entries.values()
                  if entry["precision"] == "refuse")
    payload = {
        "what_this_is": WHAT_THIS_IS,
        "generator": "scripts/committed_secrets.py --write-baseline",
        "scanner": ("engine.secrets.scan_paths, provider shapes + assignment shape + "
                    "entropy, fingerprints on"),
        "measured_on": {"commit": _commit(root),
                        "date": datetime.date.today().isoformat(),
                        "tree": "the tracked tree as it stood when the measurement ran"},
        "totals": {"hits": len(judged), "entries": len(entries),
                   "accepted_hits": accepted, "refused_hits": refused},
        "population": population,
        "hits": sorted(entries.values(),
                       key=lambda e: (e["path"], e["shape"], e["fingerprint"],
                                      e["precision"])),
    }
    if base:
        payload["measured_on"]["base"] = base
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=1)
        handle.write("\n")
    print("wrote %d hit(s) from %d scanned file(s) of %d tracked: %d accepted, %d refused" % (
        len(judged), population["scanned"], population["tracked_files"], accepted, refused))
    unexplained = [entry for entry in payload["hits"] if not entry["reason"].strip()]
    if unexplained:
        print("%d accepted hit(s) have no written reason yet, and the gate fails until each "
              "one says why it is allowed:" % len(unexplained))
        for entry in unexplained:
            print("  %s:%s  %s  %s  %s" % (entry["path"], entry.get("line"), entry["shape"],
                                           entry["fingerprint"], entry["value_redacted"]))
        return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="check the tree against the baseline (the mode CI calls)")
    parser.add_argument("--write-baseline", action="store_true",
                        help="re-measure the tree and write the baseline; by hand, never in CI")
    parser.add_argument("--baseline", default=BASELINE, help="the baseline to read or write")
    parser.add_argument("--root", default=ROOT, help="the tree to scan")
    args = parser.parse_args(argv)
    if args.write_baseline:
        if os.environ.get("CI"):
            # A baseline written by the job it gates is a permission, not a measurement: the
            # run that would fail would be the run that edits the file it is compared against.
            parser.error("--write-baseline is a hand measurement; it does not run in CI")
        return write_baseline(args.root, args.baseline)
    result = check(args.root, baseline=load(args.baseline))
    print(report(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
